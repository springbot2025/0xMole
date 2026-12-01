from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict
from itertools import islice
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time

from submission_agent.data_pipeline import load_scenario
from submission_agent.detection import analyze
from submission_agent.agent.review import apply_reviews
from submission_agent.agent.reviewer import ReviewSession
from submission_agent.adapters.zircolite import run_zircolite


ROOT = Path(__file__).resolve().parents[1]


def validate_prediction(prediction: dict, allowed: set[str]) -> None:
    # Shape, deduplication and Top-3 are guaranteed by the local selector.
    ids = prediction["physical_id_set"] + [i for values in prediction["ta_physical_ids"].values() for i in values]
    if not set(ids).issubset(allowed):
        raise ValueError("Prediction contains an ID outside the scenario index")


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def run(args) -> dict:
    source, output = args.input.resolve(), args.output.resolve()
    if output.is_relative_to(source):
        raise ValueError("Output must be outside the read-only input directory")
    output.mkdir(parents=True, exist_ok=True)
    done = output / "answers" / "done.txt"
    done.unlink(missing_ok=True)
    scenarios = [source] if (source / "Label_Index.json").is_file() else [p.parent for p in sorted(source.glob("*/Label_Index.json"))]
    if not scenarios:
        raise ValueError("No indexed scenarios found")
    expected_names = {scenario.name for scenario in scenarios}
    if any(path.parent.name not in expected_names for path in (output / "answers").glob("*/predict.json")):
        raise ValueError("Output contains predictions from different scenarios; choose a fresh output directory")
    reviewer = ReviewSession(args.reviewer.resolve())
    workspace = Path(tempfile.gettempdir()) / "0xmole"
    workspace.mkdir(exist_ok=True)
    reports = []
    for scenario in scenarios:
        started = time.monotonic()
        print(f"\n[场景] {scenario.name}")
        diagnostics = output / "diagnostics" / scenario.name
        with tempfile.TemporaryDirectory(prefix="demo-", dir=workspace) as temporary:
            work = Path(temporary)
            evidence_db = work / "events.sqlite"
            try:
                events = load_scenario(scenario, evidence_db)
            finally:
                if evidence_db.is_file():
                    diagnostics.mkdir(parents=True, exist_ok=True)
                    shutil.move(evidence_db, diagnostics / evidence_db.name)
            load_seconds = time.monotonic() - started
            print(f"[读取] {len(events)} 条记录，已保留原始 ID / 文件 / 行号，写入 SQLite")
            for e in events[:args.limit]:
                print(f"  {e.physical_id} | {e.event_type} | {e.hostname} | {e.filepath}:{e.linenumber}")
            if args.zircolite == "off":
                hits, engine = [], {"status": "disabled", "engine": "zircolite", "reason": "用户选择关闭，运行 Python 补充检测"}
            else:
                hits, engine = run_zircolite(events, work, timeout=args.engine_timeout)
        print(f"[主检测] Zircolite: {engine['status']}，命中 {len(hits)} 条")
        if engine.get("reason"):
            print(f"  {engine['reason']}")
        if args.zircolite == "required" and engine["status"] != "used":
            raise RuntimeError("Zircolite is required but did not run successfully")
        analysis = analyze(events, hits)
        print(f"[候选与关联] {len(analysis['candidates'])} 条候选，{len(analysis['actions'])} 个 Action")
        for c in analysis["candidates"][:args.limit]:
            print(f"  {c['physical_id']} | {c['source']} | score={c['score']:.2f}")
            for reason in c["reasons"]:
                print(f"    依据：{reason}")
        candidates = []
        if args.review != "off":
            review_batch = analysis["candidates"][:6]
            review_ids = {c["physical_id"] for c in review_batch}
            raw_by_id = {e.physical_id: e.raw for e in events if e.physical_id in review_ids}
            for c in review_batch:
                summary = json.dumps(raw_by_id[c["physical_id"]], ensure_ascii=False)[:1000]
                candidates.append(dict(c, summary=summary))
        reviews, review_info = reviewer.review(candidates, args.review)
        if reviews:
            analysis = apply_reviews(analysis, reviews)
        print(f"[Go/Eino] {review_info['status']}：{review_info['note']}，费用账本 ¥{review_info['accounted_yuan']:.6f}")
        for r in reviews:
            print(f"  {r['candidate_id']} | {r['decision']} | 简短依据：{r['reason']}")
        selection = analysis["selection"]
        for label, ids in (("高置信必选", selection["mandatory_ids"]), ("新增 Action 覆盖", selection["greedy_ids"])):
            print(f"[选择] {label}：{len(ids)} 条，样例：{', '.join(ids[:args.limit]) or '无'}")
        selected = set(analysis["prediction"]["physical_id_set"])
        candidate_by_id = {c["physical_id"]: c for c in analysis["candidates"]}
        exclusions = []
        for event in islice((e for e in events if e.physical_id not in selected), args.limit):
            candidate = candidate_by_id.get(event.physical_id)
            if candidate is not None:
                reason = "未通过复核或最低证据 / 新增 Action 覆盖条件"
            elif event.event_type == "network":
                reason = "未在限定时间内关联到同主机、同强进程标识的高置信进程种子"
            else:
                reason = "未产生规则或关联候选"
            exclusions.append({"physical_id": event.physical_id, "reason": reason})
            print(f"[排除] {event.physical_id}：{reason}；不代表已证明正常")
        validate_prediction(analysis["prediction"], {e.physical_id for e in events})
        for tactic, ids in analysis["prediction"]["ta_physical_ids"].items():
            print(f"[TA 排序] {tactic} → {', '.join(ids)}")
        target = output / "answers" / scenario.name / "predict.json"
        write_json(target, analysis["prediction"])
        report = {"scenario": scenario.name, "scope": "baseline_inference_without_labels",
                  "event_count": len(events), "source_counts": dict(Counter(e.filepath for e in events)),
                  "events": [asdict(e) for e in events[:args.limit]], "events_truncated": len(events) > args.limit,
                  "excluded_count": len(events) - len(selected), "load_seconds": round(load_seconds, 3),
                  "elapsed_seconds": round(time.monotonic() - started, 3), "engine": engine,
                  "review": review_info, "reviews": reviews, "exclusions": exclusions, **analysis}
        write_json(diagnostics / "analysis.json", report)
        reports.append(report)
        print(f"[输出] {target}")
        if len(selected) <= args.limit:
            print(json.dumps(analysis["prediction"], ensure_ascii=False, indent=2))
        print(f"[摘要] 读取 {len(events)} 条、选中 {len(selected)} 条、未入选 {len(events)-len(selected)} 条；耗时 {report['elapsed_seconds']:.1f}s")
    done.parent.mkdir(parents=True, exist_ok=True)
    done.write_text("", encoding="utf-8")
    print(f"\n[完成] {len(reports)} 个场景已校验，完成标志：{done}")
    return {"scenarios": reports}


def main() -> int:
    parser = argparse.ArgumentParser(description="0xMole 合成日志最小演示：输出证据分析轨迹与官方格式预测")
    parser.add_argument("--input", type=Path, default=ROOT / "demo/sample")
    parser.add_argument("--output", type=Path, default=ROOT / "demo/output")
    parser.add_argument("--zircolite", choices=("auto", "required", "off"), default="auto")
    parser.add_argument("--review", choices=("off", "mock", "live"), default="off")
    parser.add_argument("--reviewer", type=Path, default=ROOT / "go_review/bin/mole-review")
    parser.add_argument("--limit", type=int, default=8, help="控制台和报告的记录样例数；完整证据在 SQLite")
    parser.add_argument("--engine-timeout", type=int, default=30, help="Zircolite 单场超时秒数")
    try:
        run(parser.parse_args())
        return 0
    except (ValueError, OSError, RuntimeError) as error:
        print(f"demo 失败：{type(error).__name__}（请检查输入或依赖；未标记完成）", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

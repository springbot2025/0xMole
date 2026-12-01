from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
import tempfile

from .data_pipeline import load_scenario
from .detection import analyze, apply_reviews
from .reviewer import ReviewSession
from .zircolite_adapter import run_zircolite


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
    reports = []
    for scenario in scenarios:
        print(f"\n[场景] {scenario.name}")
        events = load_scenario(scenario, output / "diagnostics" / scenario.name / "events.sqlite")
        print(f"[读取] {len(events)} 条记录，已保留原始 ID / 文件 / 行号，写入 SQLite")
        for e in events:
            print(f"  {e.physical_id} | {e.event_type} | {e.hostname} | {e.filepath}:{e.linenumber}")
        with tempfile.TemporaryDirectory(prefix="0xmole-demo-") as work:
            if args.zircolite == "off":
                hits, engine = [], {"status": "disabled", "engine": "zircolite", "reason": "用户选择关闭，运行 Python 补充检测"}
            else:
                hits, engine = run_zircolite(events, Path(work))
        print(f"[主检测] Zircolite: {engine['status']}，命中 {len(hits)} 条")
        if engine.get("reason"):
            print(f"  {engine['reason']}")
        if args.zircolite == "required" and engine["status"] != "used":
            raise RuntimeError("Zircolite is required but did not run successfully")
        analysis = analyze(events, hits)
        print(f"[候选与关联] {len(analysis['candidates'])} 条候选，{len(analysis['actions'])} 个 Action")
        for c in analysis["candidates"]:
            print(f"  {c['physical_id']} | {c['source']} | score={c['score']:.2f}")
            for reason in c["reasons"]:
                print(f"    依据：{reason}")
        candidates = []
        by_id = {e.physical_id: e for e in events}
        for c in analysis["candidates"][:6]:
            candidates.append(dict(c, summary=json.dumps(by_id[c["physical_id"]].raw, ensure_ascii=False)[:1000]))
        reviews, review_info = reviewer.review(candidates, args.review)
        if reviews:
            analysis = apply_reviews(analysis, reviews)
        print(f"[Go/Eino] {review_info['status']}：{review_info['note']}，费用账本 ¥{review_info['accounted_yuan']:.6f}")
        for r in reviews:
            print(f"  {r['candidate_id']} | {r['decision']} | 简短依据：{r['reason']}")
        selection = analysis["selection"]
        print(f"[选择] 高置信必选：{', '.join(selection['mandatory_ids']) or '无'}")
        print(f"[选择] 新增 Action 覆盖：{', '.join(selection['greedy_ids']) or '无'}")
        selected = set(analysis["prediction"]["physical_id_set"])
        candidate_by_id = {c["physical_id"]: c for c in analysis["candidates"]}
        exclusions = []
        for event in events:
            if event.physical_id not in selected:
                candidate = candidate_by_id.get(event.physical_id)
                if candidate is not None:
                    reason = "未通过复核或最低证据 / 新增 Action 覆盖条件"
                elif event.event_type == "network":
                    reason = "未在限定时间内关联到同主机、同强进程标识的高置信进程种子"
                else:
                    reason = "未命中本演示的两条可疑 PowerShell 行为规则"
                exclusions.append({"physical_id": event.physical_id, "reason": reason})
                print(f"[排除] {event.physical_id}：{reason}；不代表已证明正常")
        validate_prediction(analysis["prediction"], set(by_id))
        for tactic, ids in analysis["prediction"]["ta_physical_ids"].items():
            print(f"[TA 排序] {tactic} → {', '.join(ids)}")
        target = output / "answers" / scenario.name / "predict.json"
        write_json(target, analysis["prediction"])
        report = {"scenario": scenario.name, "scope": "synthetic_demo_not_contest_score",
                  "events": [asdict(e) for e in events], "engine": engine,
                  "review": review_info, "reviews": reviews, "exclusions": exclusions, **analysis}
        write_json(output / "diagnostics" / scenario.name / "analysis.json", report)
        reports.append(report)
        print(f"[输出] {target}")
        print(json.dumps(analysis["prediction"], ensure_ascii=False, indent=2))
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
    try:
        run(parser.parse_args())
        return 0
    except (ValueError, OSError, RuntimeError) as error:
        print(f"demo 失败：{type(error).__name__}（请检查输入或依赖；未标记完成）", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

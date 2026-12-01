"""Offline evaluation only: labels never enter the demo inference pipeline."""
from __future__ import annotations

import argparse
from functools import cache
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


@cache
def official_scorer():
    candidates = [ROOT / base / "scoring/score_predictions_v2.py" for base in (
        "参赛者初始Docker", "参赛者初始Docker/参赛者初始Docker")]
    path = next((p for p in candidates if p.is_file()), None)
    if path is None:
        raise FileNotFoundError("官方 score_predictions_v2.py 缺失，不能声称官方评分")
    spec = importlib.util.spec_from_file_location("mole_official_scorer", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return path, module


def evaluate_documents(gold: dict, prediction: dict, index: dict | None = None) -> dict:
    path, scorer = official_scorer()
    report = scorer.score_submission(gold, prediction, ta_evidence_limit=3)
    ta = report["ta_stage"]
    ta.update(true_positives=ta["correct_stages"], false_positives=ta["wrong_stages"],
              false_negatives=ta["missed_stages"])
    ids = set(prediction["physical_id_set"])
    for value in prediction["ta_physical_ids"].values():
        ids.update(value if isinstance(value, list) else [value])
    report.update(
        scorer="official_script", scorer_path=str(path.relative_to(ROOT)),
        scorer_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        index_checked=index is not None,
        unknown_prediction_ids=sorted(ids.difference(index)) if index is not None else None,
        rule_sha256={str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                     for p in [ROOT / "demo/detection.py", *sorted((ROOT / "demo/rules").glob("*"))]
                     if p.is_file()},
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="离线调用官方评分器；不分析日志，不调整规则")
    parser.add_argument("--gold", type=Path, required=True)
    parser.add_argument("--prediction", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--index", type=Path)
    args = parser.parse_args()
    try:
        inputs = [args.gold, args.prediction] + ([args.index] if args.index else [])
        if args.output.resolve() in {p.resolve() for p in inputs}:
            raise ValueError("评分输出不能覆盖标签、索引或预测输入")
        gold, prediction = [json.loads(p.read_text(encoding="utf-8")) for p in inputs[:2]]
        index = json.loads(args.index.read_text(encoding="utf-8")) if args.index else None
        report = evaluate_documents(gold, prediction, index)
        report["inputs"] = {"gold": str(args.gold), "prediction": str(args.prediction)}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"官方评分：{report['overall_score_100']:.6f} / 100；报告：{args.output}")
        return 0
    except (OSError, ValueError) as error:
        print(f"离线评分失败：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

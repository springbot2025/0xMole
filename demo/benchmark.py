"""Run detection ablations and validate a selection threshold on held-out scenes."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic

from submission_agent.data_pipeline import EventRepository
from submission_agent.detection import analyze
from submission_agent.scoring import MINIMUM_EVIDENCE, reselect
from .evaluate import official_scorer
from submission_agent.adapters.zircolite import run_zircolite


THRESHOLDS = (0.70, MINIMUM_EVIDENCE, 0.80, 0.84)


def evaluate(gold, result):
    _, scorer = official_scorer()
    report = scorer.score_submission(gold, result["prediction"], ta_evidence_limit=3)
    truth = set(gold["physical_id_set"])
    pool = {c["physical_id"] for c in result.get("candidates", ())}
    predicted = set(result["prediction"]["physical_id_set"])
    report.update(candidate_count=len(pool), candidate_hits=len(truth & pool),
                  candidate_steps=sum(bool(pool.intersection(ids)) for ids in gold["storyline_attack_steps"].values()),
                  missed_at_recall=sorted(truth - pool), missed_at_selection=sorted((truth & pool) - predicted),
                  false_positive_ids=sorted(predicted - truth))
    return report


def run_scene(scene, db, baseline, output):
    started = monotonic()
    events = list(EventRepository(db).search())
    with TemporaryDirectory(prefix="mole-benchmark-") as work:
        hits, status = run_zircolite(events, Path(work), timeout=180)
    if status["status"] != "used":
        raise RuntimeError(status["reason"])
    direct = analyze(events, hits, correlate=False)
    correlated = analyze(events, hits)
    variants = {"direct": direct, "correlation_no_coverage": reselect(correlated, coverage=False), "full": correlated}
    thresholds = {f"{t:.2f}": reselect(correlated, threshold=t) for t in THRESHOLDS}
    gold = json.loads((scene / "Label.json").read_text())
    if baseline:
        prior = baseline / scene.name / "answers" / scene.name / "predict.json"
        if prior.is_file():
            old = baseline / scene.name / "diagnostics" / scene.name / "analysis.json"
            variants["baseline"] = dict(prediction=json.loads(prior.read_text()), candidates=json.loads(old.read_text())["candidates"])
    target = output / scene.name
    target.mkdir(exist_ok=True, parents=True)
    for name, result in variants.items():
        (target / f"{name}-prediction.json").write_text(json.dumps(result["prediction"], indent=2) + "\n")
    (target / "candidates.json").write_text(json.dumps(correlated["candidates"], ensure_ascii=False, indent=2) + "\n")
    report = {"indexed_records": len(events), "engine_hits": len(hits), "wall_seconds": round(monotonic() - started, 2),
              "variants": {name: evaluate(gold, result) for name, result in variants.items()},
              "thresholds": {t: evaluate(gold, result) for t, result in thresholds.items()}}
    print(scene.name, {k: round(v["score"], 3) for k, v in report["variants"].items()}, flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, required=True)
    parser.add_argument("--loaded", type=Path, required=True, help="Contains A1/A2/A3 demo run outputs")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    results = {}
    for scene in sorted(args.train.glob("A[123]")):
        db = args.loaded / scene.name / "diagnostics" / scene.name / "events.sqlite"
        with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            if connection.execute("SELECT COUNT(*) FROM load_errors").fetchone()[0]:
                raise ValueError(f"{scene.name} has unreadable indexed records")
        results[scene.name] = run_scene(scene, db, args.baseline, args.output)
    if len(results) != 3:
        raise ValueError("Threshold validation requires A1, A2 and A3")
    folds = {}
    for held_out in results:
        training = [name for name in results if name != held_out]
        def mean_score(threshold):
            return sum(results[name]["thresholds"][threshold]["score"] for name in training) / len(training)
        chosen = max(results[held_out]["thresholds"], key=lambda t: (mean_score(t), float(t)))
        folds[held_out] = {"training": training, "threshold": float(chosen), "training_mean": mean_score(chosen),
                           "held_out_score": results[held_out]["thresholds"][chosen]["score"]}
    (args.output / "benchmark.json").write_text(json.dumps({"scenes": results, "threshold_folds": folds}, indent=2) + "\n")


if __name__ == "__main__":
    main()

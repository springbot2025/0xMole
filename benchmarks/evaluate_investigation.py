"""Paired local investigation evaluation. Labels are read only after each prediction."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
from threading import Lock
from time import monotonic

from evaluate import json_file, score, truth_sets

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evaluation.evaluate_predictions import score_submission


class ObservedClient:
    def __init__(self, client):
        self.client = client
        self.shown: set[int] = set()
        self.linked: set[int] = set()
        self.screens: set[int] = set()
        self.requests: Counter[str] = Counter()
        self.lock = Lock()

    def review(self, system, user, **kwargs):
        payload = json.loads(user)
        events = payload["events"]
        seen = {int(event["id"][1:]) - 1 for event in events}
        linked = {int(event["id"][1:]) - 1 for event in events if event.get("links")}
        with self.lock:
            self.shown.update(seen)
            self.linked.update(linked)
            if payload["phase"] == "screen":
                self.screens.update(linked)
            self.requests[payload["phase"]] += 1
        if self.client is None:
            return {"findings": [], "queries": []}
        return self.client.review(system, user, **kwargs)


def run(dataset: Path, implementation: Path, use_model: bool, result_path: Path,
        candidate_probe: bool = False) -> dict:
    sys.path.insert(0, str(implementation.resolve()))
    from oxmole.detection import collect, predict
    from oxmole.investigator import investigate
    from oxmole.model_client import ModelClient
    from oxmole.runner import load_indexed_records

    scenes = sorted((dataset / "blind").glob("*/Label_Index.json"))
    if not scenes:
        raise ValueError("No scenes in dataset")
    client = ModelClient.from_environment(3) if use_model else None
    if use_model and client is None:
        raise ValueError("The selected live model is unavailable in the environment")
    reports = {}
    with ThreadPoolExecutor(max_workers=8) as network:
        for index in scenes:
            name = index.parent.name
            start = monotonic()
            rows = collect(load_indexed_records(index, index.parent / "data"), review_context=True)
            baseline = predict([row for row in rows if not getattr(row, "review_only", False)])
            observed = ObservedClient(client)
            reviewed, stats = investigate(
                rows, baseline, observed, monotonic() + 105, network, True,
                client.scene_allowance(len(scenes)) if client else None,
            ) if client or candidate_probe else (baseline, {})
            available = set(json_file(index))
            truth = dataset / "truth" / f"{name}.json"
            positive, negative = truth_sets(truth, available)
            measured = score(available, positive, negative, reviewed)
            base = score(available, positive, negative, baseline)
            screens = {rows[i].ident for i in observed.screens}
            linked = {rows[i].ident for i in observed.linked}
            shown = {rows[i].ident for i in observed.shown}
            label = json_file(truth)
            gold = label.get("gold")
            if gold is not None and (positive | negative) == available:
                for report, prediction in ((measured, reviewed), (base, baseline)):
                    official = score_submission(gold, prediction)
                    report["prediction_score"] = official["score"]
                    report["correct_tactics"] = official["ta_stage"]["correct_stages"]
                    report["tactic_count"] = official["ta_stage"]["gold_stages"]
            steps = label.get("steps") or (gold or {}).get("storyline_attack_steps", {})
            if isinstance(steps, dict):
                for report in (measured, base):
                    correct = set(report["evidence"]["tp"])
                    report["steps_total"] = len(steps)
                    report["steps_hit"] = sum(bool(set(value) & correct) for value in steps.values())
            reports[name] = {"prediction": measured, "baseline": base, "stats": stats,
                             "candidate_hits_screen": len(positive & screens),
                             "candidate_hits_all": len(positive & linked),
                             "unselected_positive_with_support": len((positive & linked) - set(baseline["physical_id_set"])),
                             "candidate_hits_shown": len(positive & shown),
                             "candidate_negatives_shown": len(negative & shown),
                             "requests": dict(observed.requests),
                             "seconds": round(monotonic() - start, 2)}
            print(name, "TP", measured["tp"], "FP", measured["fp"], "FN", measured["fn"],
                  "screen", len(positive & screens), "all", len(positive & linked), flush=True)
    result = {"implementation": str(implementation), "model": use_model,
              "candidate_probe": candidate_probe, "cases": reports,
              "transport": client.diagnostics() if client else {}}
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("implementation", type=Path)
    parser.add_argument("report", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--model", action="store_true")
    mode.add_argument("--candidates", action="store_true", help="capture candidate packets without network calls")
    args = parser.parse_args()
    run(args.dataset, args.implementation, args.model, args.report, args.candidates)


if __name__ == "__main__":
    main()

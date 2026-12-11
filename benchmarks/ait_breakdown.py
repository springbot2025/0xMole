"""Attribute a completed AIT run to its native sensor and overlapping publisher labels."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from .ait_holdout import MEMBER_BASE, SCENES, sha, streams


def breakdown(root: Path, result_roots: list[Path]) -> dict:
    cohort = json.loads((root / "source-pins.json").read_text(encoding="utf-8"))
    report = {}
    for bed in cohort:
        predicted = defaultdict(lambda: defaultdict(set))
        inventory = Counter()
        for scene in SCENES[bed]:
            index = json.loads((root / "blind" / scene / "Label_Index.json").read_text(encoding="utf-8"))
            for row in index.values():
                inventory[row["filepath"].removeprefix("data/intranet_server/")] += 1
            for result_root in result_roots:
                pred = json.loads((result_root / scene / "predict.json").read_text(encoding="utf-8"))
                if len(pred["physical_id_set"]) != len(set(pred["physical_id_set"])):
                    raise ValueError("Duplicate prediction")
                for ident in pred["physical_id_set"]:
                    source = index[ident]["filepath"].removeprefix("data/intranet_server/")
                    predicted[result_root.name][source].add(ident)
        by_model = {path.name: {"sources": {}, "labels": defaultdict(Counter)} for path in result_roots}
        for stream in streams(bed):
            source = root / "raw" / bed / "labels" / MEMBER_BASE / stream
            positive = set()
            with source.open("rb") as raw:
                for line in raw:
                    label = json.loads(line)
                    ident = "pr-" + sha(f"{bed}/{stream}/{label['line']}".encode())[:24]
                    if ident in positive:
                        raise ValueError("Duplicate original label")
                    positive.add(ident)
                    for version, model in by_model.items():
                        found = int(ident in predicted[version][stream])
                        for tag in set(label["labels"]):
                            model["labels"][tag]["positive"] += 1
                            model["labels"][tag]["tp"] += found
            for version, model in by_model.items():
                selected = predicted[version][stream]
                model["sources"][stream] = {"positive": len(positive),
                                            "negative": inventory[stream] - len(positive),
                                            "tp": len(selected & positive), "fp": len(selected - positive),
                                            "fn": len(positive - selected)}
        for model in by_model.values():
            model["fp_total"] = sum(row["fp"] for row in model["sources"].values())
            model["recall"] = (sum(row["tp"] for row in model["sources"].values()) /
                               sum(row["positive"] for row in model["sources"].values()))
            model["publisher_labels_hit"] = sum(bool(row["tp"]) for row in model["labels"].values())
            model["distinct_publisher_labels"] = len(model["labels"])
        report[bed] = by_model
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--predictions", type=Path, action="append", required=True,
                        help="One image's unmodified output directory, ending in its unique tag")
    args = parser.parse_args()
    details = breakdown(args.root, args.predictions)
    path = args.root / "label-breakdown.json"
    path.write_text(json.dumps(details, indent=2), encoding="utf-8")
    print(path)

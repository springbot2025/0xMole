"""Rebuild a full benign endpoint hour for false-positive testing on known DEDALE sensors."""

from __future__ import annotations

import argparse
import bz2
import json
from collections import defaultdict
from pathlib import Path
from zipfile import ZipFile

from .v12_holdout import (
    RangeReader, _audit_fidelity, _json, _utc_seconds, _windows_fidelity, digest,
    in_window, write_records,
)


SCENE = "endpoint-control"
SELECTED = (
    ("auditbeat", 10896385060, "31f6bb968b4323fc1787fa4f6d42d40026f657474c7330ef07b472940823cedc"),
    ("winlogbeat", 27123250952, "6e8fb2286c327e37d447b31ff68ba66ff3da897a0837a4cf607e67a905aad9cc"),
)


def build(root: Path):
    raw = root / "raw"
    raw.mkdir(exist_ok=True, parents=True)
    beginning = _utc_seconds("2024-12-29T10:00:00Z")
    end = beginning + 3600
    groups = defaultdict(list)
    counts = {}
    for sensor, size, expected in SELECTED:
        archive = f"daily_{sensor}"
        name = f"D7_H10_2024-12-29T10_{sensor}_F155.jsonl.bz2"
        path = raw / name
        if not path.is_file():
            with ZipFile(RangeReader(f"system_logs/{archive}.zip", size)) as z:
                path.write_bytes(z.read(f"{archive}/{name}"))
        if digest(path.read_bytes()) != expected:
            raise ValueError(f"Publisher member differs from fingerprint for {sensor}")
        read = included = 0
        transform = _audit_fidelity if sensor == "auditbeat" else _windows_fidelity
        with bz2.open(path, "rt", encoding="utf-8") as source:
            for line in source:
                read += 1
                record = json.loads(line)
                if in_window(_utc_seconds(record["@timestamp"]), beginning, end):
                    target, event = transform(record)
                    groups[target].append((event, "negative"))
                    included += 1
        counts[sensor] = {"source_lines": read, "in_window": included}
    target = root / "blind" / SCENE
    index = {}
    for name, records in sorted(groups.items()):
        write_records(target, name, SCENE, index, records, _json if name.endswith(".json") else str)
    (target / "Label_Index.json").write_text(json.dumps({k: loc for k, (loc, _) in index.items()}),
                                            encoding="utf-8")
    (root / "truth").mkdir(exist_ok=True)
    (root / "truth" / f"{SCENE}.json").write_text(
        json.dumps({"positive_ids": [], "negative_ids": list(index)}), encoding="utf-8")
    result = {
        "source": "https://dedale.inria.fr/attack_scenario.html",
        "basis": "The publisher identifies Dec 23–Jan 5 as normal activity. All recorded endpoint "
                 "rows within this hour from the selected archive members are evaluated as benign. "
                 "These are new raw endpoint controls from a previously studied dataset.",
        "source_hashes": {name: expected for name, _, expected in SELECTED},
        "counts": counts, "groups": {name: len(records) for name, records in groups.items()},
    }
    (root / "manifest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(counts))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    build(parser.parse_args().root)

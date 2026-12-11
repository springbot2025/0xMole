"""Freeze native Linux audit text for independent and same-sensor control replays."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from urllib.request import urlopen


BASELINE = "sha256:7fa5423452704b9bbfb0e9e99cb494467f74ebce3aadb6fe8fb752dad51d1989"
REPO = "aanand300/auditlogsbench"
REV = "369ad441f2876245d0db19990c77ccbcb74a0a3a"
DIR = "data/input/lab/task_classification/raw"
LAB = {
    "raw_2024-12-11T11-54-to-2024-12-11T11-57_benign-scenario2.log":
        "381707e78bf6d959153f1b307491969b8a22c8d01d6609e778b9b56f00adef35",
    "raw_2024-12-11T12-16-to-2024-12-11T12-21_benign-scenario3.log":
        "001db2070c2c95d10b7fd04195b7577b539ab0f82c1b558ad77bc85d766e6d63",
    "raw_2024-12-11T13-08-to-2024-12-11T13-13_benign-scenario4.log":
        "e538e2de6474740ddd1e22bf49aefb9cc72edc6be0a4386b7f585d4a93359a09",
    "raw_2024-12-11T17-08-to-2024-12-11T17-13_benign-scenario5.log":
        "5589b6da8503f4fad11fd1bf968fc219c1eb94328c3eab3d13cf72fc761c2cf8",
    "raw_2025-05-31T17-56-to-2025-05-31T18-08_benign-scenario6.log":
        "4d5f91e2799bd9a28e406be469aab49460d86297b748bfbb73555a2853a8f67a",
}
AIT_MANIFEST = "b8a522fc6c2a8bcbdc0d4925ba929dcd550d0d9bf9a16c60707ea31942e0778f"
RECORD = re.compile(rb"\btype=(\w+) msg=audit\(([0-9]+\.[0-9]+:[0-9]+)\)")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(data, expected):
    if digest(data) != expected:
        raise ValueError("Published or local fixture differs from its frozen hash")
    return data


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def emit(out, case, rel, raw, index, truth):
    rows = raw.splitlines()
    positive, negative = set(truth["positive_ids"]), set(truth["negative_ids"])
    if positive & negative or positive | negative != set(index):
        raise ValueError("Ground truth does not partition physical IDs")
    if sorted(r["linenumber"] for r in index.values()) != list(range(1, len(rows) + 1)):
        raise ValueError("Incomplete original-line index")
    kinds = Counter()
    stamps = set()
    for row in rows:
        match = RECORD.search(row)
        if match:
            kinds[match[1].decode()] += 1
            stamps.add(match[2])
        else:
            kinds["unparsed"] += 1
    scene = out / "blind" / case
    path = scene / rel
    path.parent.mkdir(parents=True)
    path.write_bytes(raw)
    write(scene / "Label_Index.json", index)
    write(out / "truth" / (case + ".json"), truth)
    return {"positive": len(positive), "negative": len(negative), "audit_events": len(stamps),
            "types": kinds, "original_sha256": digest(raw)}


def build(cache, ait, out):
    out.mkdir(parents=True)
    (out / "truth").mkdir()
    cache.mkdir(parents=True, exist_ok=True)
    catalog = {}
    for name, pin in LAB.items():
        source = cache / name
        if not source.exists():
            with urlopen(f"https://raw.githubusercontent.com/{REPO}/{REV}/{DIR}/{name}", timeout=60) as response:
                source.write_bytes(check(response.read(), pin))
        raw = check(source.read_bytes(), pin)
        case = "lab-" + name.rsplit("scenario", 1)[-1].removesuffix(".log")
        rel = "data/linux/audit/audit.log"
        index = {digest(f"{name}:{i}".encode())[:24]: {"filepath": rel, "linenumber": i}
                 for i, _ in enumerate(raw.splitlines(), 1)}
        catalog[case] = emit(out, case, rel, raw, index, {"positive_ids": [], "negative_ids": list(index)})
    previous = json.loads(check((ait / "manifest.json").read_bytes(), AIT_MANIFEST))
    for number in range(1, 5):
        old = f"ait-{number:02}"
        rel = "data/intranet_server/audit/audit.log"
        sources = {}
        for member in (f"blind/{old}/{rel}", f"blind/{old}/Label_Index.json", f"truth/{old}.json"):
            sources[member] = check((ait / member).read_bytes(), previous["fixture_sha256"][member])
        raw = sources[f"blind/{old}/{rel}"]
        index = {k: v for k, v in json.loads(sources[f"blind/{old}/Label_Index.json"]).items()
                 if v["filepath"] == rel}
        truth = {k: [v for v in vals if v in index]
                 for k, vals in json.loads(sources[f"truth/{old}.json"]).items()}
        catalog[old] = emit(out, old, rel, raw, index, truth)
    pins = {p.relative_to(out).as_posix(): digest(p.read_bytes()) for p in sorted(out.rglob("*")) if p.is_file()}
    write(out / "manifest.json", {
        "baseline_image_id": BASELINE, "external_source": f"https://github.com/{REPO}/tree/{REV}",
        "external_scope": "All five unique published benign raw Linux classification traces. Recorded on a lab "
                          "VM. Classification is at scenario level. Counts of flagged physical lines in those "
                          "scenarios are an operational proxy. Publisher removed audit filter keys and failed SSH "
                          "login rows before release. Copies in other tasks are excluded.",
        "same_sensor_source": previous["source"], "same_sensor_source_manifest": AIT_MANIFEST,
        "same_sensor_scope": "All native audit lines from open Fox and Russellmitchell development scenes. "
                             "ait-02 and ait-04 are their respective pre-incident control days. "
                             "Other scenes retain mixed native labels. Keep this panel separate from lab scenes.",
        "cases": catalog, "pins": pins,
    })
    print(digest((out / "manifest.json").read_bytes()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("cache", "ait", "out"):
        cli.add_argument(key, type=Path)
    a = cli.parse_args()
    build(a.cache, a.ait, a.out)

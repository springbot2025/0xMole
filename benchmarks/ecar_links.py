"""Check investigation lookup against the sensor's own process references, without attack labels."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys
from uuid import UUID


def uuid_field(value):
    try:
        uuid = UUID(value)
        return uuid.hex if uuid.int else ""
    except (ValueError, TypeError, AttributeError):
        return ""


def measure(scene, implementation, size):
    sys.path.insert(0, str(implementation.resolve()))
    from oxmole.detection import collect
    from oxmole.investigator import EvidenceReview
    from oxmole.runner import load_indexed_records

    launches = defaultdict(list)
    ends = {}
    records = []

    def source():
        for ident, item in load_indexed_records(scene / "Label_Index.json", scene / "data"):
            if not item["_source_path"].lower().endswith("/ecar.json"):
                continue
            host = item.get("hostname")
            kind, action = item.get("object"), item.get("action")
            entity = uuid_field(item.get("objectID"))
            actor = uuid_field(item.get("actorID"))
            ts = item.get("timestamp_ms")
            if host and ts is not None:
                if kind == "PROCESS" and action == "CREATE" and entity:
                    launches[host, entity].append((ident, ts, item.get("pid")))
                elif kind == "PROCESS" and action == "TERMINATE" and entity:
                    ends[host, entity] = min(ts, ends.get((host, entity), ts))
                if kind == "PROCESS" and action == "TERMINATE":
                    actor = entity
                if actor and kind in {"PROCESS", "FLOW", "FILE", "REGISTRY", "MODULE", "THREAD"}:
                    records.append((ident, (host, actor), ts,
                                    item.get("ppid" if (kind, action) == ("PROCESS", "CREATE") else "pid")))
            yield ident, item

    rows = collect(source(), review_context=True)
    review = EvidenceReview(rows, {"physical_id_set": [], "ta_physical_ids": {}})
    by_id = {row.ident: i for i, row in enumerate(rows)}
    truth = {}
    for ident, key, ts, pid in records:
        if len(launches[key]) != 1:
            continue
        parent, start, parent_pid = launches[key][0]
        if (parent != ident and start <= ts <= ends.get(key, ts)
                and (not pid or not parent_pid or pid == parent_pid)):
            truth[ident] = parent
    # Physical IDs are opaque hashes. Fix the sample before any lookup.
    selected = sorted(truth)[:size]
    hits = 0
    present = 0
    for ident in selected:
        if ident in by_id:
            present += 1
            hits += by_id.get(truth[ident]) in review.neighbors(by_id[ident])
    return {"scene": scene.name, "eligible": len(truth), "sample": len(selected),
            "retained": present, "correct_origin_returned": hits}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scene", type=Path)
    parser.add_argument("implementation", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--sample", type=int, default=1024)
    args = parser.parse_args()
    result = measure(args.scene, args.implementation, args.sample)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(result)

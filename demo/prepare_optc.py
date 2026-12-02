"""Convert the local OpTC pilot into indexed DataCon scenes and offline labels."""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
from zipfile import ZipFile

from .evaluate import official_scorer


DAY = "2019-09-23"
HOSTS = {"sysclient0201.systemia.com", "sysclient0205.systemia.com"}
# Ground entries in the published analyst worksheet. The malicious event-ID
# archive determines which referenced observations are positive.
STEPS = (
    ("命令执行", "TA0002", ("43fb9623", "5c6552fe")),
    ("权限提升", "TA0004", ("5cedea14", "55afc144")),
    ("凭据访问", "TA0006", ("cd005a16",)),
    ("持久化", "TA0003", ("3ee3e6e9",)),
    ("发现", "TA0007", ("944a93d0", "2e617f24", "416f0e20", "8d555b38", "9125f70e", "f7cfcf76")),
    ("收集", "TA0009", ("989d6566",)),
    ("横向移动", "TA0008", ("9bcea60a", "af9c662b")),
    ("第二台终端执行", "TA0002", ("13ae9c93",)),
    ("痕迹清理", "TA0005", ("515e06a3",)),
)


def write_json(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")


def adapted_event(original):
    record = dict(original)
    value = original["timestamp"]
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError(f"OpTC timestamp is missing its UTC offset: {value}")
    record["timestamp_ms"] = round(stamp.timestamp() * 1000)
    properties = dict(original.get("properties") or {})
    for source, target in (("dest_ip", "dst_ip"), ("dest_port", "dst_port")):
        if source in properties:
            properties[target] = properties[source]
    protocol = str(properties.get("l4protocol", ""))
    if protocol in ("6", "17"):
        properties["protocol"] = {"6": "tcp", "17": "udp"}[protocol]
    if (original["object"] == "FLOW" and original["action"] == "START"
            and properties.get("direction") == "outbound" and protocol == "6"):
        record["optc_action"] = original["action"]
        record["action"] = "CONNECT"
    record["properties"] = properties
    return record


def load_sources(source):
    with ZipFile(source / "tasks.zip") as archive:
        tasks = json.loads(archive.read("tasks.json"))
    annotated = {}
    for task in tasks:
        for line in task["raw"] or ():
            event = json.loads(line)
            if event["hostname"].lower() in HOSTS and event["timestamp"].startswith(DAY):
                annotated.setdefault(event["id"], event)
    with (source / "ecar-sample.json").open(encoding="utf-8") as handle:
        telemetry = [json.loads(line) for line in handle]
    return {"OpTC-day1-curated": list(annotated.values()), "OpTC-telemetry-sample": telemetry}


def write_scene(output, name, records, positive):
    scene = output / "input" / name
    hosts, index, by_raw_id = defaultdict(list), {}, defaultdict(list)
    for record in records:
        hosts[record["hostname"]].append(record)
    for hostname, events in sorted(hosts.items()):
        relative = f"data/{hostname}/ecar.json"
        target = scene / relative
        target.parent.mkdir(parents=True)
        with target.open("w", encoding="utf-8") as handle:
            for line, event in enumerate(events, 1):
                physical_id = f"pr-{hostname}-{line}"
                index[physical_id] = {"filepath": relative, "linenumber": line}
                by_raw_id[event["id"]].append(physical_id)
                handle.write(json.dumps(adapted_event(event), separators=(",", ":")) + "\n")
    positives = by_raw_id.keys() & positive
    physical_ids = sorted(pid for raw_id in positives for pid in by_raw_id[raw_id])
    tactics, storyline, names = defaultdict(set), {}, {}
    if name == "OpTC-day1-curated":
        for step_name, tactic, prefixes in STEPS:
            evidence = set()
            for prefix in prefixes:
                matching = [raw_id for raw_id in by_raw_id if raw_id.startswith(prefix)]
                if len(matching) != 1:
                    raise ValueError(f"Expected exactly one source record for analyst reference {prefix}")
                if matching[0] in positives:
                    evidence.update(by_raw_id[matching[0]])
            if not evidence:
                continue
            key = f"S{len(storyline) + 1}"
            storyline[key], names[key] = sorted(evidence), step_name
            tactics[tactic].update(evidence)
    gold = {"physical_id_set": physical_ids, "storyline_attack_steps": storyline,
            "ta_physical_ids": {tactic: sorted(ids) for tactic, ids in tactics.items()}}
    _, scorer = official_scorer()
    scorer.parse_gold_labels(gold)
    write_json(scene / "Label_Index.json", index)
    write_json(output / "gold" / name / "Label.json", gold)
    return {"records": len(index), "positive_records": len(physical_ids), "hosts": len(hosts), "steps": names}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--labels", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    records = load_sources(args.source)
    wanted = {record["id"] for scene in records.values() for record in scene}
    positive = set()
    with ZipFile(args.labels) as archive, archive.open("malicious.json") as handle:
        for line in handle:
            raw_id = json.loads(line)["id"]
            if raw_id in wanted:
                positive.add(raw_id)
    summary = {name: write_scene(args.output, name, events, positive) for name, events in records.items()}
    write_json(args.output / "conversion.json", summary)
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()

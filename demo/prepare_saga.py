"""Project the SAGA Patchwork campaign into indexed eCAR-shaped evidence."""
import argparse
import json
import ntpath
from collections import Counter, defaultdict
from pathlib import Path

from .evaluate import official_scorer


CAMPAIGN = "SAGA-Patchwork"
TECHNIQUES = {
    "T1566.001": ("S1", "TA0001"),
    "T1059.001": ("S2", "TA0002"),
    "T1204.002": ("S2", "TA0002"),
    "T1548.002": ("S3", "TA0004"),
    "T1005": ("S4", "TA0009"),
    "T1033": ("S5", "TA0007"),
    "T1518.001": ("S6", "TA0007"),
    "T1547.001": ("S7", "TA0003"),
    "T1021.001": ("S8", "TA0008"),
}
FILE_ACTIONS = {"CreateFile": "CREATE", "ReadFile": "READ", "WriteFile": "WRITE", "CloseFile": "CLOSE",
                "QueryDirectory": "QUERY_DIRECTORY"}
REGISTRY_ACTIONS = {"RegSetValue": "EDIT", "RegCreateKey": "ADD", "RegDeleteKey": "REMOVE",
                    "RegDeleteValue": "REMOVE", "RegOpenKey": "OPEN", "RegCloseKey": "CLOSE"}


def project(row):
    src = row["srcNode"]
    dst = row["dstNode"] or {}
    relation = row["relation"]
    process = dst if relation == "Process Create" else src
    props = {"image_path": process.get("Image") or process.get("Name"),
             "command_line": process.get("Cmdline")}
    out = {"timestamp_ms": row["timestamp"] * 1000, "hostname": CAMPAIGN,
           "pid": process.get("Pid"), "actorID": src.get("UUID"),
           "objectID": dst.get("UUID"), "saga_relation": relation, "properties": props}
    if relation == "Process Create":
        out.update(object="PROCESS", action="CREATE", ppid=src.get("Pid"))
        props["parent_image_path"] = src.get("Image") or src.get("Name")
    elif relation == "Process Start":
        out.update(object="PROCESS", action="START", objectID=process.get("UUID"))
        out.pop("actorID")
    elif dst.get("Type") == "Registry":
        out.update(object="REGISTRY", action=REGISTRY_ACTIONS.get(relation, "QUERY"))
        props.update(key=dst.get("Key"), data=dst.get("Value"))
    elif dst.get("Type") == "File":
        out.update(object="FILE", action=FILE_ACTIONS.get(relation, "QUERY"))
        path, name = dst.get("Path"), dst.get("Name")
        props["file_path"] = ntpath.join(path, name) if path and name else path or name
    elif dst.get("Type") == "Network":
        out.update(object="FLOW", action="CONNECT" if relation == "TCP Connect" else relation.split(maxsplit=1)[-1].upper())
        props.update(src_ip=dst.get("Srcaddress"), dst_ip=dst.get("Dstaddress"),
                     dst_port=dst.get("Port"), protocol=relation.split(maxsplit=1)[0].lower())
    else:
        out.update(object="OTHER", action=relation)
    return out


def write(path, data):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=None if path.name == "Label_Index.json" else 2) + "\n",
                    encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Path to Patchwork.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    scene = args.output / "input" / CAMPAIGN
    relative = f"data/{CAMPAIGN}/ecar.json"
    target = scene / relative
    target.parent.mkdir(exist_ok=True, parents=True)
    index, steps, tactics = {}, defaultdict(list), defaultdict(list)
    labels, relation_counts = Counter(), Counter()
    with args.source.open(encoding="utf-8") as records, target.open("w", encoding="utf-8") as out:
        for line, raw in enumerate(records, 1):
            record = json.loads(raw)
            pid = f"pr-saga-patchwork-{line}"
            converted = project(record)
            out.write(json.dumps(converted, separators=(",", ":")) + "\n")
            index[pid] = {"filepath": relative, "linenumber": line}
            relation_counts[record["relation"]] += 1
            label = record["label"].split("_", 1)[0]
            labels[label] += 1
            if label != "benign":
                step, tactic = TECHNIQUES[label]
                steps[step].append(pid)
                tactics[tactic].append(pid)
    gold = {"physical_id_set": sorted(pid for ids in steps.values() for pid in ids),
            "ta_physical_ids": dict(sorted(tactics.items())),
            "storyline_attack_steps": dict(sorted(steps.items()))}
    _, scorer = official_scorer()
    scorer.parse_gold_labels(gold)
    control = {"physical_id_set": gold["physical_id_set"],
               "ta_physical_ids": {key: values[:3] for key, values in tactics.items()}}
    assert scorer.score_submission(gold, control)["score"] == 100
    write(scene / "Label_Index.json", index)
    write(args.output / "gold" / CAMPAIGN / "Label.json", gold)
    write(args.output / "inventory.json", {"source": "Simple Eval Dataset/Patchwork.json", "record_count": len(index),
          "record_label_counts": labels, "relation_counts": relation_counts, "techniques": TECHNIQUES,
          "step_counts": {key: len(ids) for key, ids in sorted(steps.items())}})
    print(len(index), len(gold["physical_id_set"]), len(steps), len(tactics))


if __name__ == "__main__":
    main()

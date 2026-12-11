"""Prepare the preregistered Linux audit holdout from native logs and author-labelled steps."""

import argparse
from collections import Counter, defaultdict
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from statistics import mean
from zipfile import ZipFile

from .cam_lds_steps import NEIGHBORS, physical_lines, save
from .v12_holdout import RangeReader


TIME = re.compile(rb"\bmsg=audit\((\d+)(?:\.\d+)?:\d+\)")
PROTOCOL = {"preregistered.json": "c144c644d9d28a969669354524074f67338af91562b21dfc529bcbe350b8f8c8",
            "archive-path-correction.json": "975561138e20d05176cbd9f9db5f06ea8d7e0a731bafa377d933170d52f691ad",
            "control-preregistered.json": "ac2275ba97239603f660443eb96277611a748b70f5220c7e76ecad5f9e45cd98"}
FIXTURE = "96a8b5bc4afb7da3e2f0dc3cbdc9278c636035413ef0c222508ff4529caaafc2"


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def member(root, name, archive_size, url, path):
    local = root / "raw" / name
    if not local.exists():
        remote = RangeReader("", archive_size)
        remote.url = url
        with ZipFile(remote) as arc:
            body = arc.read(path)
        local.parent.mkdir(exist_ok=True, parents=True)
        local.write_bytes(body)
    return local


def emit(root, scene, stream, row_positions, originals, matched, source, clean=False):
    path = root / "blind" / scene / stream
    path.parent.mkdir(exist_ok=True, parents=True)
    index, evidence, negatives = {}, {}, []
    with path.open("wb") as output:
        for out_number, original in enumerate(row_positions, 1):
            row = originals[original - 1]
            ident = "pr-" + hashlib.sha256(f"{scene}\0{source}\0{original}".encode()).hexdigest()[:24]
            output.write(row + b"\n")
            index[ident] = {"filepath": stream, "linenumber": out_number}
            if original in matched:
                evidence[ident] = {"original_member": source, "original_line": original,
                                   "source_sha256": hashlib.sha256(row).hexdigest()}
            if clean:
                negatives.append(ident)
    save(root / "blind" / scene / "Label_Index.json", index)
    return evidence, negatives


def prepare(root, filtered, labels):
    for name, value in PROTOCOL.items():
        if checksum(root / name) != value:
            raise ValueError("Changed preregistration")
    plan = json.loads((root / "preregistered.json").read_text())
    correction = json.loads((root / "archive-path-correction.json").read_text())
    plan["source_hosts"][correction["step"]] = [correction["source_host"]]
    archive = plan["archives"]["manifestations_filtered.zip"]
    with filtered.open("rb") as source:
        if "md5:" + hashlib.file_digest(source, "md5").hexdigest() != archive["publisher_md5"]:
            raise ValueError("Wrong author manifestations archive")
    if checksum(labels) != plan["labels_sha256"]:
        raise ValueError("Wrong author labels")
    author_labels = json.loads(labels.read_text())
    rows_by_origin, sources, mapping = {}, {}, {}
    with ZipFile(filtered) as filtered_zip:
        for i, (step, (tactic, technique)) in enumerate(plan["steps"].items(), 1):
            if technique not in author_labels[step]["metadata"]:
                raise ValueError("Wrong technique for original step")
            [host] = plan["source_hosts"][step]
            arc = "scenario_" + step.rsplit("-", 1)[0]
            name = host + "/logs/log/audit/audit.log"
            original = arc + "/" + name
            if original not in rows_by_origin:
                local = member(root, f"{arc}/{host}/audit.log", plan["archives"][arc + ".zip"]["size"],
                               plan["dataset"] + "/files/" + arc + ".zip", original)
                sources[original] = checksum(local)
                rows_by_origin[original] = physical_lines(local.read_bytes())
            rows = rows_by_origin[original]
            reference = [line for line in physical_lines(filtered_zip.read("manifestations_filtered/steps/" +
                                                                           step + "/" + name)) if line]
            counts = Counter(reference)
            positions = defaultdict(list)
            for number, line in enumerate(rows, 1):
                if line in counts:
                    positions[line].append(number)
            gold = {positions[line][0] for line, count in counts.items() if count == 1 and len(positions[line]) == 1}
            if not gold:
                raise ValueError("No unique source lines in preregistered step")
            numbers = sorted({n for center in gold for n in range(max(1, center - NEIGHBORS),
                              min(len(rows), center + NEIGHBORS) + 1) if rows[n - 1]})
            scene = f"audit-case-{i:02}"
            evidence, negative = emit(root, scene, "data/" + host + "/audit.log", numbers, rows, gold, original)
            save(root / "truth" / (scene + ".json"),
                 {"step": step, "expected_tactic": tactic, "technique": technique, "positive_ids": sorted(evidence),
                  "negative_ids": negative, "evidence": evidence})
            missing = sum(count for line, count in counts.items() if not positions[line])
            mapping[scene] = {"step": step, "expected": [tactic, technique], "rows": len(numbers),
                              "matched": len(gold), "filtered_rows": len(reference), "unmatched": missing,
                              "ambiguous": len(reference) - missing - len(gold)}
    c = json.loads((root / "control-preregistered.json").read_text())
    control = {}
    for part in ("gather", "labels"):
        filename = part + "/" + c["member"]
        cache = member(root, "control/" + part + "/audit.log", c["archive_size"],
                       c["dataset"] + "/files/" + c["archive"], filename)
        sources[filename] = checksum(cache)
        control[part] = physical_lines(cache.read_bytes())
    malicious = {json.loads(row)["line"] for row in control["labels"] if row}
    day = date.fromisoformat(c["day_utc"])
    normal = [n for n, row in enumerate(control["gather"], 1)
              if (ts := TIME.search(row)) and datetime.fromtimestamp(int(ts[1]), timezone.utc).date() == day]
    if not normal or malicious.intersection(normal):
        raise ValueError("Control contains author-labelled positive events or is empty")
    scene = "audit-control"
    _, neg = emit(root, scene, "data/intranet/audit.log", normal, control["gather"], set(),
                  "gather/" + c["member"], clean=True)
    save(root / "truth" / (scene + ".json"), {"positive_ids": [], "negative_ids": neg, "day_utc": c["day_utc"]})
    save(root / "mapping.json", {"dataset": plan["dataset"], "steps": mapping, "controls": {scene: len(neg)},
                                "protocol_sha256": PROTOCOL, "original_members_sha256": sources,
                                "fixture_sha256": {p.relative_to(root).as_posix(): checksum(p)
                                                   for k in ("blind", "truth") for p in sorted((root / k).rglob("*"))
                                                   if p.is_file()}})
    print("fixture seal", checksum(root / "mapping.json"), "steps", len(mapping), "control", len(neg))


def evaluate(root, releases):
    seal = root / "mapping.json"
    if checksum(seal) != FIXTURE:
        raise ValueError("Frozen native fixture manifest changed")
    spec = json.loads(seal.read_text())
    for name, value in spec["fixture_sha256"].items():
        if checksum(root / name) != value:
            raise ValueError("Frozen native fixture content changed")
    result = {"fixture_sha256": FIXTURE, "sources": spec["dataset"], "versions": {}}
    for version, folder in zip(("before", "after"), releases, strict=True):
        report = json.loads((folder / "report.json").read_text())
        if report["live"] or (folder / "done.txt").read_bytes():
            raise ValueError("Expected completed offline release")
        cases = {}
        for name, step in spec["steps"].items():
            truth = json.loads((root / "truth" / (name + ".json")).read_text())
            pred = json.loads((folder / name / "predict.json").read_text())
            predicted = set(pred["physical_id_set"])
            pos = set(truth["positive_ids"])
            evidence = pred["ta_physical_ids"].get(truth["expected_tactic"], [])
            if isinstance(evidence, str):
                evidence = [evidence]
            cases[name] = {"step": step["step"], "expected": step["expected"], "positive": len(pos),
                           "tp": len(pos & predicted), "fn": len(pos - predicted),
                           "expected_tactic_physical_hits": len(pos.intersection(evidence)),
                           "unknown_selected": len(predicted - pos)}
        negative = sum(spec["controls"].values())
        fp = sum(report["scenes"][name]["fp"] for name in spec["controls"])
        total_pos = sum(c["positive"] for c in cases.values())
        tp = sum(c["tp"] for c in cases.values())
        result["versions"][version] = {"digest": report["digest"], "steps": cases,
            "positive_proxy_physical": total_pos, "tp": tp, "fn": total_pos - tp,
            "step_macro_recall": mean(c["tp"] / c["positive"] for c in cases.values()),
            "micro_recall": tp / total_pos, "steps_with_physical": sum(c["tp"] > 0 for c in cases.values()),
            "steps_with_expected_tactic": sum(c["expected_tactic_physical_hits"] > 0 for c in cases.values()),
            "unjudged_selected": sum(c["unknown_selected"] for c in cases.values()),
            "control_negative": negative, "control_fp": fp, "control_tn": negative - fp}
    save(root / "comparison.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("filtered", type=Path, nargs="?")
    parser.add_argument("labels", type=Path, nargs="?")
    parser.add_argument("--compare", type=Path, nargs=2)
    opt = parser.parse_args()
    if opt.compare:
        evaluate(opt.root, opt.compare)
    elif opt.filtered and opt.labels:
        prepare(opt.root, opt.filtered, opt.labels)
    else:
        parser.error("Provide source archives or --compare OLD NEW")

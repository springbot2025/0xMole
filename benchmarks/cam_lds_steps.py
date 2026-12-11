"""Reproduce four pre-registered CAM-LDS v1 step windows from unmodified original telemetry."""

import argparse
from collections import Counter, defaultdict
from hashlib import md5, sha256
import json
from pathlib import Path
from zipfile import ZipFile


PINS = {"manifestations_filtered.zip": "e9d17ad99897b952abddb25838a56a7b",
        "scenario_2_cron.zip": "c33aca73d6962414bd6c2c3f82b934c4"}
STREAMS = {"videoserver/logs/log/audit/audit.log": "data/videoserver/audit.log",
           "inetfw/logs/log/syslog": "data/inetfw/syslog"}
NEIGHBORS = 32


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=True, indent=2), encoding="utf-8")


def physical_lines(data):
    return [line.removesuffix(b"\r") for line in data.split(b"\n")]


def prepare(root, scenario_archive=None):
    protocol = json.loads((root / "preregistered.json").read_text())
    files = {name: root / name for name in PINS}
    if scenario_archive:
        files["scenario_2_cron.zip"] = scenario_archive
    for archive, digest in PINS.items():
        with files[archive].open("rb") as stream:
            result = md5(usedforsecurity=False)
            for block in iter(lambda: stream.read(2**20), b""):
                result.update(block)
        if result.hexdigest() != digest:
            raise ValueError(f"Publisher checksum mismatch for {archive}")
    with ZipFile(files["manifestations_filtered.zip"]) as filtered, ZipFile(files["scenario_2_cron.zip"]) as scenario:
        originals = {name: physical_lines(scenario.read("scenario_2_cron/" + name)) for name in STREAMS}
        manifest = {}
        for ordinal, (step, expected) in enumerate(protocol["steps"].items(), 1):
            scene = f"case-{ordinal:02d}"
            prefix = "manifestations_filtered/steps/" + step + "/"
            target = root / "blind" / scene
            index, source_map, stats = {}, {}, {}
            for member in filtered.infolist():
                if member.is_dir() or not member.filename.startswith(prefix):
                    continue
                name = member.filename.removeprefix(prefix)
                if name not in STREAMS:
                    stats[name] = {"excluded": "orchestration or unsupported telemetry"}
                    continue
                rows = originals[name]
                ref = [line for line in physical_lines(filtered.read(member)) if line]
                counts = Counter(ref)
                positions = defaultdict(list)
                for number, row in enumerate(rows, 1):
                    if row in counts:
                        positions[row].append(number)
                gold = {positions[row][0] for row, count in counts.items() if count == 1 and len(positions[row]) == 1}
                missing = sum(count for row, count in counts.items() if not positions[row])
                stats[name] = {"filtered": len(ref), "unique_original": len(gold), "missing": missing,
                               "ambiguous": len(ref) - len(gold) - missing}
                if not gold:
                    continue
                numbers = sorted({idx for center in gold for idx in range(max(1, center - NEIGHBORS),
                                  min(len(rows), center + NEIGHBORS) + 1) if rows[idx - 1]})
                dest = target / STREAMS[name]
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("wb") as handle:
                    for line_no, original_no in enumerate(numbers, 1):
                        row = rows[original_no - 1]
                        handle.write(row + b"\n")
                        ident = "pr-" + sha256(f"{scene}\0{name}\0{original_no}".encode()).hexdigest()[:24]
                        index[ident] = {"filepath": STREAMS[name], "linenumber": line_no}
                        if original_no in gold:
                            source_map[ident] = {"original_member": "scenario_2_cron/" + name,
                                                 "original_line": original_no, "source_sha256": sha256(row).hexdigest()}
            if not index or not source_map:
                raise ValueError(f"No source-matched observations for {step}")
            save(target / "Label_Index.json", index)
            save(root / "truth" / (scene + ".json"), {"positive_ids": sorted(source_map), "negative_ids": [],
                 "basis": "Unique bytes from the authors' filtered step manifestations. Attack-related proxies; "
                          "the technique is not adjudicated at individual line level.", "step": step,
                 "expected_tactic": expected[0], "evidence": source_map})
            manifest[scene] = {"step": step, "expected": expected, "rows": len(index),
                               "matched": len(source_map), "sources": stats}
    save(root / "mapping.json", {"dataset": protocol["dataset"], "neighbors_each_side": NEIGHBORS,
         "archives_md5": PINS, "steps": manifest})
    print([(scene, v["step"], v["matched"], v["rows"]) for scene, v in manifest.items()])


def compare(root, runs):
    mapping = json.loads((root / "mapping.json").read_text())["steps"]
    result = {}
    for run in runs:
        release = json.loads((run / "report.json").read_text())
        scenes = {}
        for scene, info in mapping.items():
            truth = json.loads((root / "truth" / (scene + ".json")).read_text())
            pred = json.loads((run / scene / "predict.json").read_text())
            positives, selected = set(truth["positive_ids"]), set(pred["physical_id_set"])
            matched = positives & selected
            expected = set(pred["ta_physical_ids"].get(truth["expected_tactic"], []))
            scenes[scene] = {"step": info["step"], "source_manifestations": len(positives),
                             "indexed": info["rows"], "manifestation_matches": len(matched),
                             "expected_tactic_matches": len(expected & positives),
                             "selected_unjudged": len(selected - positives)}
        result[release["digest"]] = {"model_enabled": release["live"], "scenes": scenes,
                                    "matched_steps": sum(s["manifestation_matches"] > 0 for s in scenes.values()),
                                    "correct_tactic_steps": sum(s["expected_tactic_matches"] > 0 for s in scenes.values())}
    save(root / "compared.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--scenario-archive", type=Path)
    parser.add_argument("--compare", nargs=2, type=Path, metavar=("BASELINE", "CANDIDATE"))
    args = parser.parse_args()
    if args.compare:
        compare(args.root, args.compare)
    else:
        prepare(args.root, args.scenario_archive)

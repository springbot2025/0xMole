"""Measure publisher-mapped steps on complete, previously disclosed CAM-LDS host streams."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import shutil
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1] / ".local-output"
ARCHIVE = ROOT / "v14-host/cam-lds"
STREAMS = ("audit/audit.log", "auth.log", "syslog")
TACTICS = dict(zip(
    ("initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
     "credential-access", "discovery", "lateral-movement", "collection", "exfiltration",
     "command-and-control", "impact", "reconnaissance", "resource-development"),
    ("TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0006", "TA0007", "TA0008",
     "TA0009", "TA0010", "TA0011", "TA0040", "TA0043", "TA0042"), strict=True))


def read(path):
    return json.loads(path.read_bytes())


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")


def prepare(dest):
    meta = ARCHIVE / "labels.json"
    assert hashlib.sha256(meta.read_bytes()).hexdigest() == "cc27fee6d78b6de3d5d2172b334269bbcd9747dac80b6882e8982229b2540afe"
    with (ARCHIVE / "manifestations_filtered.zip").open("rb") as stream:
        assert hashlib.file_digest(stream, "md5").hexdigest() == "e9d17ad99897b952abddb25838a56a7b"
    labels = read(meta)
    if dest.exists():
        raise FileExistsError(dest)
    with ZipFile(ARCHIVE / "manifestations_filtered.zip") as archive:
        for folder, prefix in (("v18-independent/round2", "first"), ("v19-independent", "second")):
            for key in ("a", "b"):
                directory = ROOT / folder
                if prefix == "first":
                    pins = read(directory / "archive-verification.json")[key]
                    variant = pins["zip"].removesuffix(".zip")
                    checksums = {k: v["sha256"] for k, v in pins["native_raw"].items()}
                else:
                    pins = read(directory / (key + "-verified.json"))
                    variant, checksums = pins["name"], pins["files"]
                case = prefix + "-" + key
                fixture = dest / "blind" / case
                steps = {s: row for s, row in labels.items() if s.startswith(variant.removeprefix("scenario_") + "-")}
                assert steps
                manifest = {s: [] for s in steps}
                index = {}
                for filename in STREAMS:
                    local = directory / "raw" / key / filename
                    assert hashlib.sha256(local.read_bytes()).hexdigest() == checksums[filename]
                    by_bytes = defaultdict(list)
                    for step in steps:
                        member = f"manifestations_filtered/steps/{step}/videoserver/logs/log/{filename}"
                        if member not in archive.NameToInfo:
                            continue
                        for line, n in Counter(archive.read(member).splitlines()).items():
                            if line and n == 1:
                                by_bytes[line].append(step)
                    relative = "data/videoserver/" + filename
                    target = fixture / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(local, target)
                    originals = {}
                    with local.open("rb") as source:
                        for ordinal, line in enumerate(source, 1):
                            line = line.rstrip(b"\r\n")
                            ident = "pr-" + hashlib.sha256(f"{case}/{relative}/{ordinal}".encode()).hexdigest()[:24]
                            index[ident] = {"filepath": relative, "linenumber": ordinal}
                            if line in by_bytes:
                                originals[line] = None if line in originals else ident
                    for line, ident in originals.items():
                        if ident:
                            for step in by_bytes[line]:
                                manifest[step].append(ident)
                # ATT&CK metadata is step-level only. Multiple possible tactics cannot label a particular row.
                tactics = defaultdict(set)
                for step, matched in manifest.items():
                    names = {tag for technique in steps[step].get("metadata", {}).values() for tag in technique.get("tactics", [])}
                    if len(names) == 1 and matched:
                        name, = names
                        if name in TACTICS:
                            tactics[TACTICS[name]].update(matched)
                positives = sorted({i for matched in manifest.values() for i in matched})
                save(fixture / "Label_Index.json", index)
                save(dest / "truth" / (case + ".json"), {
                    "positive_ids": positives, "negative_ids": [], "steps": manifest,
                    "eligible_tactics": {k: sorted(v) for k, v in tactics.items()},
                    "source": variant, "streams_sha256": checksums})
                print(case, len(index), len(positives), sum(bool(ids) for ids in manifest.values()), len(steps), len(tactics))


def score(dest, outputs):
    result = {}
    for path in sorted((dest / "truth").glob("*.json")):
        truth, pred = read(path), read(outputs / path.stem / "predict.json")
        selected = set(pred["physical_id_set"])
        gold = set(truth["positive_ids"])
        steps = {k: len(selected.intersection(v)) for k, v in truth["steps"].items()}
        tactics = {}
        for k, v in truth["eligible_tactics"].items():
            submitted = pred["ta_physical_ids"].get(k, [])
            top = [submitted] if isinstance(submitted, str) else submitted[:3]
            tactics[k] = len(set(top).intersection(v))
        result[path.stem] = dict(record_hits=len(gold & selected), gold_records=len(gold),
            unjudged_selected=len(selected - gold), steps_hit=sum(bool(x) for x in steps.values()),
            observable_steps=sum(bool(v) for v in truth["steps"].values()), declared_steps=len(steps),
            tactics_hit=sum(bool(x) for x in tactics.values()), eligible_tactics=len(tactics),
            steps=steps, tactics=tactics)
    save(outputs / "cam-step-projection.json", result)
    for name, row in result.items():
        print(name, {k: v for k, v in row.items() if k not in {"steps", "tactics"}})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("fixture", type=Path)
    cli.add_argument("--score", type=Path)
    args = cli.parse_args()
    if args.score:
        score(args.fixture, args.score)
    else:
        prepare(args.fixture)

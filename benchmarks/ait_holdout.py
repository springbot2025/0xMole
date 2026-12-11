"""Freeze source-labelled Linux audit, authentication and access logs from AIT-LDSv2.1."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from pathlib import Path
from zipfile import ZipFile

from .v12_holdout import RangeReader


RECORD = "https://zenodo.org/records/19483937"
PINNED_SOURCES = "6bb59549c38d7e6c1e3725b7b5ac81091701e7f56ad1568b32cb4353762d00f6"
CONFIRMATION_SOURCES = "2996cd7a4217199e68134e0cd55ef0b91dc28fea2f7f799bdcc9187c12b9bfbf"
# In each cohort two untouched testbeds, three native streams and complete
# pre-incident control days were chosen before running either detector.
ARCHIVES = {
    "fox": (688586900, "intranet.price.fox.org-access.log.2", date(2022, 1, 16)),
    "russellmitchell": (522084364, "intranet.smith.russellmitchell.com-access.log.2", date(2022, 1, 22)),
    "harrison": (667985140, "intranet.mannsmith.harrison.com-access.log.1", date(2022, 2, 6)),
    "santos": (576734274, "intranet.smith.santos.com-access.log", date(2022, 1, 15)),
}
SCENES = {"fox": ("ait-01", "ait-02"), "russellmitchell": ("ait-03", "ait-04"),
          "harrison": ("ait-05", "ait-06"), "santos": ("ait-07", "ait-08")}
MEMBER_BASE = "intranet_server/logs/"
AUDIT_TIME = re.compile(rb"msg=audit\(([0-9]+)\.")
ACCESS_TIME = re.compile(rb"\[([0-9]{2}/[A-Za-z]{3}/[0-9]{4}):")
SYSLOG_DAY = re.compile(rb"^([A-Za-z]{3}\s+[0-9]{1,2})\s")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def streams(testbed: str) -> tuple[str, ...]:
    return ("audit/audit.log", "auth.log", "apache2/" + ARCHIVES[testbed][1])


def download(root: Path, testbed: str) -> dict:
    size = ARCHIVES[testbed][0]
    reader = RangeReader("", size)
    reader.url = f"{RECORD}/files/{testbed}_no-pcaps.zip"
    hashes = {}
    with ZipFile(reader) as archive:
        for stream in streams(testbed):
            for directory in ("gather", "labels"):
                name = f"{directory}/{MEMBER_BASE}{stream}"
                member = archive.getinfo(name)
                if member.file_size > 100_000_000 or member.compress_size > 4_000_000:
                    raise ValueError(f"Unexpected ZIP entry size: {name}")
                destination = root / "raw" / testbed / name
                destination.parent.mkdir(exist_ok=True, parents=True)
                if destination.is_file():
                    data = destination.read_bytes()
                    if len(data) != member.file_size or zlib.crc32(data) != member.CRC:
                        raise ValueError(f"Cached member failed ZIP integrity check: {name}")
                else:
                    for attempt in range(3):
                        try:
                            with archive.open(member) as source:
                                data = b"".join(iter(lambda: source.read(512 * 1024), b""))
                            break
                        except (OSError, subprocess.SubprocessError):
                            if attempt == 2:
                                raise
                    destination.write_bytes(data)
                hashes[name] = sha(data)
    return hashes


def event_day(stream: str, raw: bytes) -> date:
    if stream == "audit/audit.log":
        match = AUDIT_TIME.search(raw)
        if match:
            return datetime.fromtimestamp(int(match[1]), timezone.utc).date()
    elif stream == "auth.log":
        # All selected simulations occurred wholly within the year 2022.
        match = SYSLOG_DAY.search(raw)
        if match:
            return datetime.strptime("2022 " + match[1].decode("ascii"), "%Y %b %d").date()
    else:
        match = ACCESS_TIME.search(raw)
        if match:
            return datetime.strptime(match[1].decode("ascii"), "%d/%b/%Y").date()
    raise ValueError(f"Cannot certify pre-incident day for a line in {stream}")


def emit(root: Path, testbed: str, hashes: dict) -> dict:
    control_day = ARCHIVES[testbed][2]
    scene_names = SCENES[testbed]
    index = {name: {} for name in scene_names}
    truth = {name: {"positive_ids": [], "negative_ids": []} for name in scene_names}
    counts = {name: {} for name in scene_names}
    for stream in streams(testbed):
        contents = {}
        for prefix in ("gather", "labels"):
            name = f"{prefix}/{MEMBER_BASE}{stream}"
            data = (root / "raw" / testbed / name).read_bytes()
            if sha(data) != hashes[name]:
                raise ValueError(f"Changed pinned member: {name}")
            contents[prefix] = data
        labelled = set()
        for raw in contents["labels"].splitlines():
            label = json.loads(raw)
            ordinal = label["line"]
            if type(ordinal) is not int or ordinal < 1 or ordinal in labelled or not label["labels"]:
                raise ValueError(f"Ambiguous label in {testbed}/{stream}")
            labelled.add(ordinal)
        target = "data/intranet_server/" + stream
        output = {name: [] for name in scene_names}
        totals = {name: Counter() for name in scene_names}
        original = contents["gather"].split(b"\n")
        if original[-1] == b"":
            original.pop()
        if not labelled or max(labelled) > len(original):
            raise ValueError(f"Missing or out-of-range labels: {stream}")
        for ordinal, raw in enumerate(original, 1):
            control = event_day(stream, raw) == control_day
            scene = scene_names[1 if control else 0]
            positive = ordinal in labelled
            if control and positive:
                raise ValueError("Publisher label contradicts selected pre-incident control date")
            key = sha(f"{testbed}/{stream}/{ordinal}".encode())[:24]
            identifier = "pr-" + key
            output[scene].append(raw)
            if identifier in index[scene]:
                raise ValueError("Record ID collision")
            index[scene][identifier] = {"filepath": target, "linenumber": len(output[scene])}
            truth[scene]["positive_ids" if positive else "negative_ids"].append(identifier)
            totals[scene]["positive" if positive else "negative"] += 1
        for scene in scene_names:
            counts[scene][stream] = dict(totals[scene])
            if output[scene]:
                destination = root / "blind" / scene / target
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(b"\n".join(output[scene]) + b"\n")
    for scene in scene_names:
        (root / "blind" / scene / "Label_Index.json").write_text(json.dumps(index[scene]), encoding="utf-8")
        (root / "truth").mkdir(exist_ok=True)
        (root / "truth" / f"{scene}.json").write_text(json.dumps(truth[scene]), encoding="utf-8")
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--confirmation", action="store_true",
                        help="Freeze the later, separately selected Harrison and Santos cohort")
    args = parser.parse_args()
    root = args.root
    root.mkdir(exist_ok=True, parents=True)
    cohort = ("harrison", "santos") if args.confirmation else ("fox", "russellmitchell")
    pinned = root / "source-pins.json"
    if not pinned.exists():
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = {name: pool.submit(download, root, name) for name in cohort}
            pins = {name: job.result() for name, job in futures.items()}
        pinned.write_text(json.dumps(pins, indent=2), encoding="utf-8")
    pins = json.loads(pinned.read_text(encoding="utf-8"))
    fingerprint = sha(json.dumps(pins, sort_keys=True, separators=(",", ":")).encode())
    expected = CONFIRMATION_SOURCES if args.confirmation else PINNED_SOURCES
    if set(pins) != set(cohort) or fingerprint != expected:
        raise ValueError("Sources differ from the frozen holdout")
    counts = {name: emit(root, name, pins[name]) for name in cohort}
    frozen = {str(p.relative_to(root).as_posix()): sha(p.read_bytes()) for directory in ("truth", "blind")
              for p in sorted((root / directory).rglob("*")) if p.is_file()}
    manifest = {"source": RECORD, "source_pins_sha256": sha(pinned.read_bytes()), "records": counts,
                "control_days": {name: str(ARCHIVES[name][2]) for name in cohort},
                "scope": "All original lines from paired native audit/auth/vhost access files. "
                         "One pre-incident day in each testbed is isolated as a negative control. "
                         "Per publisher, an unlabeled line in a labeled file is normal.",
                "fixture_sha256": frozen}
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(counts))


if __name__ == "__main__":
    main()

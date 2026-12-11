"""Adapt recorded OTRF APT29 Day 1 Windows events and published evidence anchors."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
from collections import defaultdict
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen
from xml.etree import ElementTree as ET
from zipfile import ZipFile


SCENE = "otrf-apt29-day1"
DATA_REV = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
EVIDENCE_REV = "1c168729ce2978a6e99f1cb2f81aa655587c1221"
DATA_SOURCE = (
    f"https://github.com/OTRF/Security-Datasets/tree/{DATA_REV}/"
    "datasets/compound/apt29/day1"
)
ANCHOR_SOURCE = (
    f"https://github.com/vitaweav-droid/apt29-windows-incident-investigation/blob/{EVIDENCE_REV}/"
    "02_Investigation/master_timeline.csv"
)
ARCHIVE_URL = (
    f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{DATA_REV}/"
    "datasets/compound/apt29/day1/apt29_evals_day1_manual.zip"
)
ANCHOR_URL = (
    f"https://raw.githubusercontent.com/vitaweav-droid/apt29-windows-incident-investigation/"
    f"{EVIDENCE_REV}/02_Investigation/master_timeline.csv"
)
ARCHIVE_SHA256 = "98a073140860560d70080ace9142961be4f64b4862bae892d62d0f254d0fdbe5"
ANCHOR_SHA256 = "d3acff8cf44cb65159d31d8c5da12b77befc37e1ab2ea27b690859d8d4d0e8f8"
ARCHIVE_MEMBER = "apt29_evals_day1_manual_2020-05-01225525.json"
INVALID_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
HOSTNAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.-]*\Z")
SYSTEM_FIELDS = frozenset({
    "EventID", "Hostname", "Channel", "SourceName", "RecordNumber", "UtcTime",
    "@timestamp", "@version", "EventTime", "EventReceivedTime", "host", "port",
    "tags",
})


def sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def source_file(path: Path, url: str, digest: str) -> Path:
    if not path.exists():
        with TemporaryDirectory(dir=path.parent) as temporary:
            pending = Path(temporary) / path.name
            with urlopen(url, timeout=30) as response, pending.open("wb") as handle:
                shutil.copyfileobj(response, handle)
            if sha256(pending) != digest:
                raise ValueError(f"Unexpected digest for {url}")
            pending.replace(path)
    if sha256(path) != digest:
        raise ValueError(f"Unexpected digest for {path}")
    return path


def source_group(channel: str) -> str:
    if "sysmon" in channel:
        return "sysmon"
    if "powershell" in channel:
        return "powershell"
    if channel == "security":
        return "security"
    if channel == "system":
        return "system"
    return "other"


def utc_timestamp(record: dict, group: str) -> str:
    stamp = record.get("UtcTime") if group == "sysmon" else record.get("@timestamp")
    stamp = str(stamp or record.get("@timestamp") or "")
    return stamp.replace("T", " ").removesuffix("Z")


def render_event(record: dict, timestamp: str) -> str:
    event = ET.Element("Event")
    system = ET.SubElement(event, "System")
    ET.SubElement(system, "Provider", Name=str(record.get("SourceName", "")))
    ET.SubElement(system, "EventID").text = str(record["EventID"])
    ET.SubElement(system, "EventRecordID").text = str(record.get("RecordNumber", ""))
    ET.SubElement(system, "TimeCreated", SystemTime=timestamp.replace(" ", "T") + "Z")
    ET.SubElement(system, "Channel").text = record["Channel"]
    ET.SubElement(system, "Computer").text = record["Hostname"]
    data = ET.SubElement(event, "EventData")
    for key, value in record.items():
        if key not in SYSTEM_FIELDS and isinstance(value, (str, int, float, bool)):
            ET.SubElement(data, "Data", Name=key).text = INVALID_XML.sub("\ufffd", str(value))
    return ET.tostring(event, encoding="unicode")


def adapt(root: Path) -> dict:
    raw = root / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    archive = source_file(raw / "apt29-canonical-day1.zip", ARCHIVE_URL, ARCHIVE_SHA256)
    anchors_csv = source_file(raw / "master_timeline.csv", ANCHOR_URL, ANCHOR_SHA256)
    with anchors_csv.open(encoding="utf-8-sig", newline="") as handle:
        anchors = list(csv.DictReader(handle))
    anchor_lookup = {}
    for index, anchor in enumerate(anchors):
        provider, codes = anchor["Log Source"].lower().split()
        for event_id in codes.split("/"):
            anchor_lookup[anchor["UTC Time"], anchor["Host"].lower(), provider, event_id] = index

    scene = root / "blind" / SCENE
    truth_path = root / "truth" / f"{SCENE}.json"
    if scene.exists() or truth_path.exists():
        raise FileExistsError(f"Use a new benchmark root or remove previous generated files: {root}")

    scene.parent.mkdir(parents=True, exist_ok=True)
    truth_path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=root) as temporary:
        staged = Path(temporary) / SCENE
        index_map = {}
        numbers = defaultdict(int)
        matches = defaultdict(list)
        with ExitStack() as stack:
            zipped = stack.enter_context(ZipFile(archive))
            source = stack.enter_context(zipped.open(ARCHIVE_MEMBER))
            files = {}
            for number, line in enumerate(source, 1):
                if not line.strip():
                    continue
                record = json.loads(line)
                host = record["Hostname"].lower()
                if not HOSTNAME.fullmatch(host):
                    raise ValueError(f"Unexpected hostname at source line {number}")
                group = source_group(record["Channel"].lower())
                timestamp = utc_timestamp(record, group)
                relative = f"data/{host}/windows_event_{group}.xml"
                if relative not in files:
                    target = staged / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    files[relative] = stack.enter_context(target.open("w", encoding="utf-8", newline="\n"))
                files[relative].write(render_event(record, timestamp) + "\n")
                numbers[relative] += 1
                digest = hashlib.blake2s(f"{SCENE}:{number}".encode(), digest_size=12).hexdigest()
                physical_id = f"pr-{digest}"
                index_map[physical_id] = {"filepath": relative, "linenumber": numbers[relative]}
                anchor = anchor_lookup.get((timestamp, host.split(".", 1)[0], group, str(record["EventID"])))
                if anchor is not None:
                    matches[anchor].append(physical_id)

        # The registry row explicitly describes a batch of settings created on
        # one key. At its exact timestamp, the seven joined events share that key.
        expected_counts = [7 if a["Log Source"] == "Sysmon 12/13" else 1 for a in anchors]
        actual_counts = [len(matches[i]) for i in range(len(anchors))]
        if len(anchors) != 25 or actual_counts != expected_counts:
            raise ValueError(f"Unexpected match counts for published event anchors: {actual_counts}")
        positive = [physical_id for i in range(len(anchors)) for physical_id in matches[i]]
        truth = {
            "source": [DATA_SOURCE, ANCHOR_SOURCE],
            "label_method": "Exact UTC millisecond, short hostname, Windows provider group, and EventID join.",
            "notes": [
                "Public host telemetry only. Every unlisted event is unjudged.",
                "Twenty-five independent analyst timeline entries cover 31 confirmed trace records.",
                "This partial ground truth measures anchor coverage only.",
                "OTRF archive uses the same SHA-256 as the independently published investigation.",
            ],
            "positive_ids": positive,
            "negative_ids": [],
            "events": [
                {"time_utc": a["UTC Time"], "host": a["Host"], "stream": a["Log Source"],
                 "interpretation": a["Analyst Interpretation"], "physical_ids": matches[i]}
                for i, a in enumerate(anchors)
            ],
        }
        (staged / "Label_Index.json").write_text(json.dumps(index_map), encoding="utf-8")
        pending_truth = Path(temporary) / "truth.json"
        pending_truth.write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
        staged.replace(scene)
        pending_truth.replace(truth_path)
    return {"indexed": len(index_map), "positive": len(positive), "anchors": len(anchors)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    print(json.dumps(adapt(args.root.resolve())))


if __name__ == "__main__":
    main()

"""Freeze two source-labeled panels without running or consulting either detector."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from ipaddress import ip_address
import json
from pathlib import Path
import re
from urllib.request import urlopen
from zipfile import ZipFile

from .v12_holdout import RangeReader


CTU = "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/"
AIT = "https://zenodo.org/records/19483937"
CAPTURES = (
    "CTU-IoT-Malware-Capture-3-1", "CTU-IoT-Malware-Capture-8-1",
    "CTU-IoT-Malware-Capture-20-1", "CTU-IoT-Malware-Capture-21-1",
    "CTU-IoT-Malware-Capture-34-1", "CTU-IoT-Malware-Capture-42-1",
    "CTU-Honeypot-Capture-4-1", "CTU-Honeypot-Capture-5-1",
)
ARCHIVES = {"wardbeck": 818462147, "wilson": 1083526183}
STREAMS = {
    "dnsmasq.log": "inet-firewall/logs/dnsmasq.log",
    "audit.log": "intranet_server/logs/audit/audit.log",
    "auth.log": "intranet_server/logs/auth.log",
    "share-audit.log": "internal_share/logs/audit/audit.log",
}
DNS = re.compile(r"^(\w{3}\s+\d+\s+\d\d:\d\d:\d\d) dnsmasq\[\d+\]: query\[([^\]]+)\] (\S+) from (\S+)$")
PINS = json.loads(Path(__file__).with_name("v14_source_pins.json").read_text("utf-8"))
ANCESTORS = {"attacker", "foothold", "escalate", "dnsteal", "escalated_command"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, separators=(",", ":")) + "\n", encoding="utf-8")


def verify(path, root):
    if digest(path.read_bytes()) != PINS[path.relative_to(root).as_posix()]:
        raise ValueError(f"Source checksum changed at {path}")


def fetch_ctu(root, capture):
    path = root / "ctu" / "raw" / (capture + ".log")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with urlopen(f"{CTU}{capture}/bro/conn.log.labeled", timeout=90) as source:
            data = source.read(35_000_001)
        if len(data) > 35_000_000:
            raise ValueError("Unexpected capture size")
        path.write_bytes(data)
    verify(path, root)


def fetch_ait(root, deployment):
    remote = RangeReader("", ARCHIVES[deployment])
    remote.url = f"{AIT}/files/{deployment}_no-pcaps.zip"
    local = root / "ait" / "raw" / deployment
    missing = [(part, name) for part in ("gather", "labels") for name in STREAMS
               if not (local / part / name).exists()]
    if missing:
        with ZipFile(remote) as archive:
            for part, name in missing:
                member = archive.getinfo(f"{part}/{STREAMS[name]}")
                if member.file_size > 75_000_000:
                    raise ValueError(f"Unexpected archive member {member.filename}")
                dest = local / part / name
                dest.parent.mkdir(exist_ok=True, parents=True)
                with archive.open(member) as source, dest.open("wb") as target:
                    while block := source.read(512 * 1024):
                        target.write(block)
    for part in ("gather", "labels"):
        for name in STREAMS:
            verify(local / part / name, root)


def ctu_flows(path):
    columns = []
    with path.open(encoding="utf-8") as source:
        for ordinal, line in enumerate(source, 1):
            if line.startswith("#fields"):
                columns = line.split()[1:]
                if columns[-2:] not in (["label", "det_label"], ["label", "detailed-label"]):
                    raise ValueError("Unexpected Zeek label columns")
            elif line.startswith("#"):
                continue
            else:
                row = dict(zip(columns, line.split(), strict=True))
                leaf = row.pop(columns[-1])
                label = row.pop("label").lower()
                if label not in {"benign", "malicious"} or (leaf == "-") != (label == "benign"):
                    raise ValueError(f"Unrecognized source label in {path}:{ordinal}")
                fields = {k: v for k, v in row.items() if v not in {"-", "(empty)"}}
                yield ordinal, json.dumps(fields, separators=(",", ":")), ([] if leaf == "-" else [leaf])


def ait_stream(root, name, exclusions):
    truth = {}
    with (root / "labels" / name).open(encoding="utf-8") as source:
        for line in source:
            data = json.loads(line)
            ordinal, labels = data["line"], data["labels"]
            if ordinal in truth or type(ordinal) is not int or ordinal < 1 or not labels:
                raise ValueError(f"Invalid AIT source label in {name}")
            truth[ordinal] = labels
    with (root / "gather" / name).open(encoding="utf-8") as source:
        for ordinal, line in enumerate(source, 1):
            text = line.rstrip("\r\n")
            labels = truth.pop(ordinal, [])
            if name == "dnsmasq.log":
                match = DNS.fullmatch(text)
                if not match:
                    exclusions["nonquery_labeled" if labels else "nonquery_normal"] += 1
                    continue
                stamp, qtype, qname, client = match.groups()
                ts = datetime.strptime("2022 " + stamp, "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
                fields = {"ts": int(ts.timestamp()), "qtype_name": qtype,
                          "query": qname, "id.orig_h": str(ip_address(client))}
                text = json.dumps(fields, separators=(",", ":"))
            yield ordinal, text, labels
    if truth:
        raise ValueError(f"Unmapped original line in {name}")


def scene(panel, anonymous, source_name, sources):
    blind = panel / "blind" / anonymous
    truth_dir = panel / "truth"
    truth_dir.mkdir(exist_ok=True, parents=True)
    index, positive, negative = {}, [], []
    steps = defaultdict(list)
    sources_count = {}
    for original, target_path, rows in sources:
        out = blind / target_path
        out.parent.mkdir(exist_ok=True, parents=True)
        counts = Counter()
        with out.open("w", encoding="utf-8", newline="\n") as target:
            for number, (ordinal, data, labels) in enumerate(rows, 1):
                ident = "pr-" + digest(f"{source_name}/{original}/{ordinal}".encode())[:24]
                if ident in index:
                    raise ValueError("Duplicate physical record ID")
                target.write(data + "\n")
                index[ident] = {"filepath": target_path, "linenumber": number}
                (positive if labels else negative).append(ident)
                counts["positive" if labels else "negative"] += 1
                for label in sorted(set(labels) - ANCESTORS):
                    steps[label].append(ident)
        sources_count[original] = dict(counts)
    write_json(blind / "Label_Index.json", index)
    write_json(truth_dir / (anonymous + ".json"), {
        "positive_ids": positive, "negative_ids": negative, "publisher_behaviors": steps,
    })
    return {"original": source_name, "target": anonymous, "streams": sources_count,
            "publisher_behaviors": {name: len(values) for name, values in steps.items()}}


def build(root):
    with ThreadPoolExecutor(max_workers=5) as pool:
        jobs = [pool.submit(fetch_ctu, root, c) for c in CAPTURES]
        jobs += [pool.submit(fetch_ait, root, a) for a in ARCHIVES]
        for job in jobs:
            job.result()
    panels = {"ctu": [], "ait": []}
    for i, capture in enumerate(CAPTURES, 1):
        raw = root / "ctu" / "raw" / (capture + ".log")
        panels["ctu"].append(scene(root / "ctu", f"net-{i:02}", capture, [
            ("conn.log.labeled", "data/sensor/conn.json", ctu_flows(raw))]))
    for i, deployment in enumerate(ARCHIVES, 1):
        exclusions = Counter()
        logs = root / "ait" / "raw" / deployment
        streams = [(name, "data/" + path.replace("/logs/", "/"), ait_stream(logs, name, exclusions))
                   for name, path in STREAMS.items() if name != "dnsmasq.log"]
        streams.append(("dnsmasq.log", "data/inet-firewall/dns.json", ait_stream(logs, "dnsmasq.log", exclusions)))
        result = scene(root / "ait", f"mixed-{i:02}", deployment, streams)
        result["dns_outside_query_scope"] = dict(exclusions)
        panels["ait"].append(result)
    files = {str(f.relative_to(root).as_posix()): digest(f.read_bytes())
             for area in ("blind", "truth") for f in sorted(root.glob(f"*/{area}/**/*")) if f.is_file()}
    manifest = {"sources": [CTU, AIT], "panels": panels, "source_sha256": PINS, "fixture_sha256": files,
                "definition": "Coverage counts scene and source behavior pairs with at least one correct original "
                              "physical ID. CTU detailed labels describe traffic behavior, not a timed APT chain. "
                              "AIT overlapping parent labels are excluded from behavior counts. AIT DNS only "
                              "contains directly observed query lines, preserving the client, name and type, "
                              "with no invented response, destination, transaction ID or port. Complete native "
                              "audit/auth streams include both positive and source-defined normal records."}
    write_json(root / "manifest.json", manifest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    build(parser.parse_args().root)

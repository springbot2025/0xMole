"""Evaluate DEDALE's known incident alongside simultaneous benign records on the same host."""

from __future__ import annotations

import argparse
import bz2
import json
import re
import struct
import subprocess
import zlib
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from .v12_holdout import RangeReader, _audit_fidelity, _json, digest, stage_labels, write_records


MEMBER = "D19_H11_2025-01-10T11_auditbeat_F444.jsonl.bz2"
MEMBER_SHA = "38eb6b2c52ae52ea05d7c2db726adb88d0afc22ca3092974f42172a9bd0eed49"
WINDOW = re.compile(rb'"@timestamp"\s*:\s*"2025-01-10T11:(?:3[3-9]|4[0-3]):')
SCENE = "mixed-audit"


def fetch_member(path: Path):
    reader = RangeReader("system_logs/daily_auditbeat.zip", 10896385060)
    with ZipFile(reader) as zipped:
        entry = zipped.getinfo(f"daily_auditbeat/{MEMBER}")
        if entry.compress_type != ZIP_DEFLATED or entry.compress_size != 72819786:
            raise ValueError("Unexpected source ZIP entry")
        reader.seek(entry.header_offset)
        header = reader.read(30)
        if not header.startswith(b"PK\x03\x04"):
            raise ValueError("Invalid ZIP local member header")
        name_size, extra_size = struct.unpack_from("<HH", header, 26)
        start = entry.header_offset + 30 + name_size + extra_size
        length = entry.compress_size
        chunk_size = 1024 * 1024

        def fetch(offset):
            size = min(chunk_size, length - offset)
            first = start + offset
            chunk = subprocess.run(
                ["curl.exe", "-fLsS", "--retry", "3", "--retry-all-errors", "--max-time", "45",
                 "--range", f"{first}-{first + size - 1}", "--max-filesize", str(size), reader.url],
                capture_output=True, check=True, timeout=190,
            ).stdout
            if len(chunk) != size:
                raise ValueError("Incomplete archive range")
            return chunk

        with ThreadPoolExecutor(max_workers=8) as pool:
            compressed = b"".join(pool.map(fetch, range(0, length, chunk_size)))
        result = zlib.decompress(compressed, -zlib.MAX_WBITS)
        if len(result) != entry.file_size or zlib.crc32(result) != entry.CRC:
            raise ValueError("ZIP member CRC mismatch")
        partial = path.with_suffix(".ready")
        partial.write_bytes(result)
        partial.replace(path)


def identity(row: dict) -> str:
    # Match the complete original event. A PID, a sequence or a timestamp alone
    # need not be unique and must not silently assign a negative sibling row.
    return digest(json.dumps(row, sort_keys=True, separators=(",", ":")).encode())


def main(root: Path):
    raw = root / "raw"
    raw.mkdir(exist_ok=True, parents=True)
    linux = raw / MEMBER
    if not linux.exists():
        fetch_member(linux)
    if digest(linux.read_bytes()) != MEMBER_SHA:
        raise ValueError("Incident endpoint member differs from the pinned sample")
    label_file = stage_labels(root)
    official = {}
    hosts = set()
    with ZipFile(label_file) as archive:
        for kind in ("1", "1_and_2"):
            name = f"system_labels/internal_server/malicious_events_class_{kind}.jsonl"
            counter = Counter()
            with archive.open(name) as labels:
                for raw_line in labels:
                    if WINDOW.search(raw_line):
                        row = json.loads(raw_line)
                        hosts.add(row["host"]["id"])
                        counter[identity(row)] += 1
            official[kind] = counter
    if len(hosts) != 1 or not official["1"] or official["1"] - official["1_and_2"]:
        raise ValueError("Expected one fully covered incident host and nested class-1 labels")
    if any(n != 1 for n in official["1_and_2"].values()):
        raise ValueError("Source does not uniquely identify published observations")
    rows = defaultdict(list)
    seen = set()
    counts = Counter()
    with bz2.open(linux, "rb") as source:
        for raw_line in source:
            if not WINDOW.search(raw_line):
                continue
            event = json.loads(raw_line)
            if event["host"]["id"] not in hosts:
                continue
            key = identity(event)
            if key in official["1_and_2"] and key in seen:
                raise ValueError("A ground-truth observation has duplicate raw matches")
            if key in official["1_and_2"]:
                seen.add(key)
            kind = ("positive" if key in official["1"] else
                    "unjudged" if key in official["1_and_2"] else "negative")
            path, record = _audit_fidelity(event)
            rows[path].append((record, kind))
            counts[kind] += 1
    if seen != set(official["1_and_2"]):
        raise ValueError(f"Unmatched supplied gold events: {len(set(official['1_and_2']) - seen)}")
    target = root / "blind" / SCENE
    index = {}
    for path, records in sorted(rows.items()):
        write_records(target, path, SCENE, index, records, _json)
    (target / "Label_Index.json").write_text(json.dumps({k: loc for k, (loc, _) in index.items()}),
                                            encoding="utf-8")
    (root / "truth").mkdir(exist_ok=True)
    truth = {kind + "_ids": [k for k, (_, label) in index.items() if label == kind]
             for kind in ("positive", "negative")}
    (root / "truth" / f"{SCENE}.json").write_text(json.dumps(truth), encoding="utf-8")
    meta = {"source": "https://dedale.inria.fr/download.html", "archive_member": MEMBER,
            "member_sha256": MEMBER_SHA, "labels_sha256": digest(label_file.read_bytes()),
            "window_utc": ["2025-01-10T11:33:00Z", "2025-01-10T11:44:00Z"],
            "counts": counts, "matched_complete_records": len(seen),
            "basis": "Incident envelope around previously studied class-1 timestamps, selected before "
                     "comparison. All events in the original stream for the same host and window "
                     "are present. All class-1/2 original rows must match byte-equivalent JSON "
                     "objects. Unlisted rows are background by the publisher's process-based labeling; "
                     "class-2-only observations are unjudged."}
    (root / "manifest.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(counts))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    main(parser.parse_args().root)

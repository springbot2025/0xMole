"""Adapt public Wazuh records from Linux-APT-Dataset-2024 to the case input layout."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shlex
import shutil
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen


SOURCE = "https://doi.org/10.5281/zenodo.10685642"
LABEL_SOURCE = "https://data.mendeley.com/datasets/5x68fv63sh/2"
CONTENT_ROOT = "https://zenodo.org/api/records/10685642/files"
SHARDS = {
    "01-05-October.csv": "b4bba4858808a2198d375ce9817cf8c3",
    "26-27-December.csv": "b15ad5cd44226b387119701ded0590d0",
    "06-07-January.csv": "a7992c2aa4bf3100b15e95127cfd4cff",
}
DEFAULT_ROOT = Path(__file__).resolve().parents[1] / ".local-output" / "public-benchmark" / "linux_apt"
HOST = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
AUDIT_TIME = re.compile(r"\baudit\((\d{9,11})(?:\.(\d{1,6}))?:\d+\)")
HTTP_ACCESS = re.compile(r'^\S+ .*?\[[^\]]+\]\s+"\S+\s+\S+\s+HTTP/[\d.]+"\s+\d{3}\b')
SYSLOG_LOCATIONS = {
    "/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages",
    "/var/log/kern.log", "/var/log/daemon.log",
}
EXECVE = {
    "c000003e": {"59", "322"},  # x86-64
    "40000003": {"11", "358"},  # i386
    "c00000b7": {"221", "281"},  # aarch64
}
FIM_ACTIONS = {"added": "CREATE", "modified": "MODIFY", "deleted": "DELETE"}
NO_VALUE = {"", "-", "[ ]", "[]", "null"}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def fetch_shard(raw_root: Path, name: str, expected: str) -> Path:
    target = raw_root / name
    if target.is_file():
        with target.open("rb") as handle:
            if hashlib.file_digest(handle, "md5").hexdigest() == expected:
                return target
    raw_root.mkdir(parents=True, exist_ok=True)
    partial = target.with_suffix(".csv.part")
    with urlopen(f"{CONTENT_ROOT}/{name}/content", timeout=60) as response, partial.open("wb") as handle:
        shutil.copyfileobj(response, handle)
    with partial.open("rb") as handle:
        if hashlib.file_digest(handle, "md5").hexdigest() != expected:
            raise ValueError(f"Zenodo checksum mismatch for {name}")
    partial.replace(target)
    return target


def field(row: dict[str, str], name: str) -> str:
    value = (row.get(f"_source.{name}") or "").strip()
    return "" if value.casefold() in NO_VALUE else value


def archive_time(row: dict[str, str]) -> datetime | None:
    value = field(row, "@timestamp") or field(row, "timestamp")
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(value, "%b %d, %Y @ %H:%M:%S.%f")
        except ValueError:
            return None
    # The export's unzoned wall clock agrees with the UTC audit epochs in these shards.
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed


def process_row(row: dict[str, str], host: str) -> dict | None:
    action = field(row, "data.audit.syscall")
    arch = field(row, "data.audit.arch").casefold()
    if field(row, "data.audit.success") != "yes" or action not in EXECVE.get(arch, set()):
        return None
    image = field(row, "data.audit.exe")
    raw = field(row, "full_log")
    stamp = AUDIT_TIME.search(raw)
    if not image.startswith("/") or stamp is None:
        return None
    timestamp_ms = int(stamp[1]) * 1000 + int((stamp[2] or "").ljust(3, "0")[:3])
    args = [field(row, f"data.audit.execve.a{i}") for i in range(32)]
    argv = args[:next((i for i, value in enumerate(args) if not value), len(args))]
    command_line = shlex.join(argv) if argv else ""
    properties = {"image_path": image, "command_line": command_line}
    if cwd := field(row, "data.audit.cwd"):
        properties["cwd"] = cwd
    # Successful execve is a new execution for this PID. There is no exit or
    # reliable parent image in these Wazuh records, so keep only observed IDs.
    record = {
        "timestamp_ms": timestamp_ms,
        "hostname": host,
        "object": "PROCESS",
        "action": "CREATE",
        "properties": properties,
    }
    for source, target in (("pid", "pid"), ("ppid", "ppid"), ("uid", "principal")):
        if value := field(row, f"data.audit.{source}"):
            record[target] = value
    return record


def fim_row(row: dict[str, str], host: str) -> dict | None:
    path = field(row, "syscheck.path")
    action = FIM_ACTIONS.get(field(row, "syscheck.event"))
    stamp = archive_time(row)
    if not path.startswith("/") or not action or stamp is None:
        return None
    return {
        "timestamp_ms": int((stamp - EPOCH).total_seconds() * 1000),
        "hostname": host,
        "object": "FILE",
        "action": action,
        "properties": {"file_path": path},
    }


def adapt(row: dict[str, str]) -> tuple[str, str, str] | None:
    agent = field(row, "agent.name").casefold()
    if not HOST.fullmatch(agent) or len(agent) > 100:
        return None
    host = f"host-{agent}"
    location = field(row, "location")
    if location == "/var/log/audit/audit.log":
        if event := process_row(row, host):
            return f"data/{host}/ecar.json", json.dumps(event, ensure_ascii=False), "audit_exec"
        return None
    if location == "syscheck":
        if event := fim_row(row, host):
            return f"data/{host}/ecar.json", json.dumps(event, ensure_ascii=False), "file_integrity"
        return None
    raw = " ".join((field(row, "full_log")).splitlines()).replace("\0", "")
    if not raw:
        return None
    if location in SYSLOG_LOCATIONS:
        if stamp := archive_time(row):
            return f"data/{host}/syslog.log", f"{stamp.isoformat()} {raw}", "syslog"
        return None
    if location.endswith("/access.log") and HTTP_ACCESS.match(raw):
        return f"data/{host}/web_access.log", raw, "http_access"
    return None


def adapt_shard(source: Path, output: Path) -> tuple[str, Counter]:
    scene = f"linux-apt-{source.stem.casefold()}"
    scene_root = output / "blind" / scene
    scene_root.mkdir(parents=True, exist_ok=True)
    index = {}
    positives: list[str] = []
    negatives: list[str] = []
    totals: Counter[str] = Counter()
    line_numbers: Counter[str] = Counter()
    files = {}
    with source.open(encoding="utf-8-sig", newline="") as handle, ExitStack() as outputs:
        reader = csv.DictReader(handle)
        for ordinal, row in enumerate(reader, 1):
            totals["source_rows"] += 1
            converted = adapt(row)
            if converted is None:
                totals["omitted_rows"] += 1
                continue
            relative, text, kind = converted
            ident = "pr-" + hashlib.sha256(f"10685642/{source.name}/{ordinal}".encode()).hexdigest()[:24]
            if relative not in files:
                target = scene_root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                files[relative] = outputs.enter_context(target.open("w", encoding="utf-8", newline="\n"))
            files[relative].write(text + "\n")
            line_numbers[relative] += 1
            index[ident] = {"filepath": relative, "linenumber": line_numbers[relative]}
            annotated = bool(field(row, "rule.mitre.id"))
            (positives if annotated else negatives).append(ident)
            totals["positive" if annotated else "negative"] += 1
            totals[kind] += 1
    if not index:
        raise ValueError(f"{source.name} has no compatible event rows")
    (scene_root / "Label_Index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    truth = output / "truth" / f"{scene}.json"
    truth.parent.mkdir(parents=True, exist_ok=True)
    truth.write_text(json.dumps({
        "source": SOURCE,
        "shard": source.name,
        "label_method": f"Wazuh MITRE technique tagged vs. untagged, following source convention ({LABEL_SOURCE})",
        "notes": [
            "Weak record labels reflect upstream Wazuh rules, with no causal step annotations.",
            "Untagged records are background proxies and may contain unrecognized attack evidence.",
            "Compatible subset includes observed successful audit execs, file integrity, syslog and HTTP.",
            "Attack attempts, detector alerts, posture checks, and incomplete or incompatible rows are omitted.",
            "A log entry may have been aggregated by Wazuh before export. A single CSV row remains one record here.",
        ],
        "coverage": dict(totals),
        "positive_ids": positives,
        "negative_ids": negatives,
    }, indent=2) + "\n", encoding="utf-8")
    return scene, totals


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_ROOT)
    args = parser.parse_args()
    csv.field_size_limit(10_000_000)
    for name, checksum in SHARDS.items():
        shard = fetch_shard(args.output / "raw", name, checksum)
        scene, counts = adapt_shard(shard, args.output)
        print(json.dumps({"scene": scene, **counts}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

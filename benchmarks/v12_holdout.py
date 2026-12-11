"""Build a digest-pinned, cross-source enterprise holdout from the DEDALE release."""

from __future__ import annotations

import argparse
import bz2
import csv
import hashlib
import io
import json
import subprocess
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from .otrf import HOSTNAME, INVALID_XML, source_group


SETUP_SOURCE = "https://dedale.inria.fr/download.html"
BASE = "https://dedale.inria.fr/data/"
LABELS = "system_logs/system_labels.zip"
LABEL_SHA256 = "729ac223a89c70f771861920b6b9ee3ab1bb5569e12ec54c04f380aadf574dc7"
NETWORK = ("network_logs/zeek/orange_dmz.zip", 415_796_741)
SYSLOG = ("system_logs/daily_syslog.zip", 125_537_856)
CONTEXT_STREAMS = ("dns", "http", "ssl", "x509", "smb_files")
SCOPES = {
    "dedale-early": ("D15_2025-01-06", "2025-01-06T10:00:00", "2025-01-06T12:00:00",
                     ("D15_H10_2025-01-06T10_syslog_F347.jsonl.bz2",)),
    "dedale-later": ("D19_2025-01-10", "2025-01-10T11:00:00", "2025-01-10T12:00:00",
                     ("D19_H11_2025-01-10T11_syslog_F444.jsonl.bz2",)),
    "dedale-background": ("D7_2024-12-29", "2024-12-29T00:00:00", "2024-12-30T00:00:00", ()),
}
LABEL_MEMBERS = {
    "windows": "system_labels/clients_1_and_2/malicious_events_class_1.jsonl",
    "linux": "system_labels/internal_server/malicious_events_class_1.jsonl",
}
RANGE_CACHE = 256 * 1024
MAX_ZIP_MEMBER = 25 * 1024 * 1024
MAX_EXPANDED_MEMBER = 96 * 1024 * 1024


class RangeReader(io.RawIOBase):
    """Read selected ZIP members with bounded public HTTPS requests."""

    def __init__(self, relative: str, size: int):
        self.url = BASE + relative
        self.size = size
        self.position = 0
        self.start = 0
        self.buffer = b""

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.position

    def seek(self, value: int, origin: int = 0) -> int:
        self.position = {0: 0, 1: self.position, 2: self.size}[origin] + value
        return self.position

    def read(self, size: int = -1) -> bytes:
        available = self.size - self.position
        count = available if size == -1 else min(size, available)
        if count <= 0:
            return b""
        if count > MAX_ZIP_MEMBER:
            raise ValueError("Archive read exceeds the benchmark's bounded selection")
        if not self.start <= self.position <= self.start + len(self.buffer) - count:
            length = min(available, max(count, RANGE_CACHE))
            last = self.position + length - 1
            self.buffer = subprocess.run(
                ["curl.exe", "-fLsS", "--range", f"{self.position}-{last}", "--max-time", "25",
                 "--max-filesize", str(length), self.url],
                capture_output=True, check=True, timeout=28,
            ).stdout
            if len(self.buffer) != length:
                raise OSError("Unexpected response length from the public ZIP range mirror")
            self.start = self.position
        offset = self.position - self.start
        self.position += count
        return self.buffer[offset:offset + count]


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def stage_labels(root: Path) -> Path:
    path = root / "raw" / "system_labels.zip"
    if not path.exists():
        content = subprocess.run(
            ["curl.exe", "-fLsS", "--max-time", "20", "--max-filesize", "3000000", BASE + LABELS],
            check=True, capture_output=True, timeout=24,
        ).stdout
        if digest(content) != LABEL_SHA256:
            raise ValueError("Publisher label ZIP differs from pinned file")
        path.write_bytes(content)
    if digest(path.read_bytes()) != LABEL_SHA256:
        raise ValueError("Publisher label ZIP differs from pinned file")
    return path


def _member(archive: ZipFile, name: str) -> bytes:
    item = archive.getinfo(name)
    if item.compress_size > MAX_ZIP_MEMBER or item.file_size > MAX_EXPANDED_MEMBER:
        raise ValueError(f"Selected ZIP entry exceeds the bounded size: {name}")
    # ZipFile verifies the member CRC after decompression.
    return archive.read(item)


def prepare_sources(root: Path) -> dict[str, dict[str, str]]:
    raw = root / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    stage_labels(root)
    previous_path = raw / "sources.json"
    previous = json.loads(previous_path.read_text(encoding="utf-8")) if previous_path.exists() else {}
    if previous and all((raw / filename).is_file() and
                        digest((raw / filename).read_bytes()) == expected
                        for members in previous.values() for filename, expected in members.items()):
        return previous

    def network_scene(scope: tuple[str, tuple]) -> tuple[str, dict[str, str]]:
        scene, (day, *_rest) = scope
        output = {}
        streams = ("conn_labeled.csv", *(f"{x}.log" for x in CONTEXT_STREAMS))
        with ZipFile(RangeReader(*NETWORK)) as archive:
            for stream in streams:
                name = f"orange_dmz/{day}_output_orange_dmz_Zeek/{stream}"
                if name not in archive.NameToInfo:
                    if stream == "conn_labeled.csv":
                        raise ValueError(f"Missing official label CSV: {name}")
                    continue
                info = archive.getinfo(name)
                if stream != "conn_labeled.csv" and (
                    info.compress_size > MAX_ZIP_MEMBER or info.file_size > MAX_EXPANDED_MEMBER
                ):
                    continue
                local = f"{scene}-{stream}"
                path = raw / local
                content = path.read_bytes() if path.exists() else _member(archive, name)
                output[local] = digest(content)
                if previous and previous[scene].get(local) != output[local]:
                    raise ValueError(f"Publisher member differs from selected file: {name}")
                if not path.exists():
                    path.write_bytes(content)
        return scene, output

    with ThreadPoolExecutor(max_workers=3) as pool:
        hashes = dict(pool.map(network_scene, SCOPES.items()))
    with ZipFile(RangeReader(*SYSLOG)) as archive:
        for scene, (_, _, _, members) in SCOPES.items():
            for member in members:
                local = f"{scene}-{member}"
                path = raw / local
                content = path.read_bytes() if path.exists() else _member(archive, "daily_syslog/" + member)
                hashes[scene][local] = digest(content)
                if previous and previous[scene].get(local) != hashes[scene][local]:
                    raise ValueError(f"Publisher member differs from selected file: {member}")
                if not path.exists():
                    path.write_bytes(content)
    previous_path.write_text(json.dumps(hashes, indent=2) + "\n", encoding="utf-8")
    return hashes


def load_frozen_sources(root: Path) -> dict[str, dict[str, str]]:
    """Verify the frozen fixture's pinned inputs without downloading or writing."""
    raw = root / "raw"
    manifest = json.loads((raw / "sources.json").read_text(encoding="utf-8"))
    if set(manifest) != SCOPES.keys():
        raise ValueError("Frozen source manifest does not cover every DEDALE scope")
    if digest((raw / "system_labels.zip").read_bytes()) != LABEL_SHA256:
        raise ValueError("Frozen label source digest mismatch")
    for members in manifest.values():
        for filename, expected in members.items():
            if Path(filename).name != filename or digest((raw / filename).read_bytes()) != expected:
                raise ValueError(f"Frozen source digest mismatch: {filename}")
    return manifest


def _utc_seconds(stamp: str) -> float:
    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return parsed.timestamp() if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc).timestamp()


def in_window(timestamp: float, start: float, end: float) -> bool:
    return start <= timestamp < end


def write_records(target: Path, path: str, scene: str, index: dict, labelled: list,
                  serializer) -> None:
    if not labelled:
        return
    log = target / path
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("w", encoding="utf-8", newline="\n") as output:
        for number, (record, klass) in enumerate(labelled, 1):
            raw = f"{scene}:{path}:{number}".encode()
            ident = "pr-" + hashlib.blake2s(raw, digest_size=12).hexdigest()
            index[ident] = ({
                "filepath": path,
                "linenumber": number,
            }, klass)
            output.write(serializer(record) + "\n")


def _json(record: dict) -> str:
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


def _windows(record: dict) -> tuple[str, str]:
    winlog = record["winlog"]
    channel = winlog.get("channel", "")
    host = (winlog.get("computer_name") or record["host"]["name"]).casefold()
    if not HOSTNAME.fullmatch(host):
        raise ValueError(f"Invalid host in public event")
    event = ET.Element("Event")
    system = ET.SubElement(event, "System")
    ET.SubElement(system, "Provider", Name=winlog.get("provider_name", ""))
    ET.SubElement(system, "EventID").text = str(record["event"]["code"])
    ET.SubElement(system, "TimeCreated", SystemTime=record["@timestamp"])
    ET.SubElement(system, "EventRecordID").text = str(winlog.get("record_id", ""))
    ET.SubElement(system, "Channel").text = channel
    ET.SubElement(system, "Computer").text = host
    data = ET.SubElement(event, "EventData")
    fields = dict(winlog.get("event_data", {}))
    if "message" in record:
        fields.setdefault("Message", record["message"])
    powershell = record.get("powershell", {})
    script = powershell.get("file", {}).get("script_block_text")
    if script:
        fields.setdefault("ScriptBlockText", script)
    if command := record.get("process", {}).get("command_line"):
        fields.setdefault("CommandLine", command)
    for key, value in fields.items():
        if value is not None:
            ET.SubElement(data, "Data", Name=key).text = INVALID_XML.sub("\ufffd", str(value))
    return f"data/{host}/windows_event_{source_group(channel.casefold())}.xml", ET.tostring(event, encoding="unicode")


def _audit(record: dict) -> tuple[str, dict]:
    process = record.get("process", {})
    action = record.get("event", {}).get("action", "")
    audit = record.get("auditd", {})
    syscall = audit.get("data", {}).get("syscall", "")
    kinds = {
        "opened-file": ("file", "open"), "renamed": ("file", "rename"),
        "connected-to": ("flow", "start"), "bound-socket": ("flow", "bind"),
        "started-session": ("user_session", "start"), "executed": ("process", "start"),
        "changed-identity-of": ("process", "change"), "allocated-memory": ("memory", "allocate"),
    }
    kind, operation = kinds.get(action, ("audit", action or syscall))
    host = record["host"]["name"].casefold()
    if not HOSTNAME.fullmatch(host):
        raise ValueError("Invalid public audit host")
    parent = process.get("parent", {}).get("pid", process.get("ppid"))
    file_path = record.get("file", {}).get("path", "")
    source = record.get("source", {})
    destination = record.get("destination", {})
    props = {
        "command_line": process.get("command_line") or process.get("title") or " ".join(process.get("args", [])),
        "image_path": process.get("executable", ""),
        "file_path": file_path,
        "syscall": syscall,
        "src_ip": source.get("ip"),
        "src_port": source.get("port"),
        "dst_ip": destination.get("ip"),
        "dst_port": destination.get("port"),
        "session_id": audit.get("session"),
        "result": audit.get("result"),
    }
    return f"data/{host}/ecar.json", {
        "timestamp_ms": int(_utc_seconds(record["@timestamp"]) * 1000),
        "hostname": host,
        "object": kind,
        "action": operation,
        "pid": process.get("pid"),
        "ppid": parent,
        "properties": {key: value for key, value in props.items() if value not in ("", None)},
    }


def _tsv(path: Path):
    fields = []
    with path.open(encoding="utf-8", newline="") as source:
        for line in source:
            line = line.rstrip("\r\n")
            if line.startswith("#fields\t"):
                fields = line.split("\t")[1:]
            elif line and not line.startswith("#"):
                if not fields and line.startswith("{"):
                    yield json.loads(line)
                    continue
                yield dict(zip(fields, line.split("\t"), strict=True))


def _connections(path: Path, start: float, end: float):
    aliases = {
        "ip_src": "id.orig_h", "port_src": "id.orig_p",
        "ip_dst": "id.resp_h", "port_dst": "id.resp_p",
    }
    withheld = {"date", "label", "step", "attack_step", "tactic", "technique", "comments"}
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, delimiter=";")
        if not reader.fieldnames or {"label", "ts", *aliases} - set(reader.fieldnames):
            raise ValueError("Published flow CSV is missing required columns")
        for row in reader:
            if not in_window(float(row["ts"]), start, end):
                continue
            label = row["label"].strip()
            if label not in {"0", "1", "2"}:
                raise ValueError("Unexpected published flow label")
            klass = {"0": "negative", "1": "positive", "2": "unjudged"}[label]
            yield {aliases.get(key, key): value for key, value in row.items()
                   if key not in withheld}, klass


def _syslog(path: Path, start: float, end: float):
    with bz2.open(path, "rt", encoding="utf-8") as source:
        for line in source:
            if not line.strip():
                continue
            row = json.loads(line)
            stamp = row.get("@timestamp", "")
            if not stamp or not in_window(_utc_seconds(stamp), start, end):
                continue
            message = row.get("message", "")
            if not isinstance(message, str) or not message.strip():
                continue
            source_host = row.get("host", "sensor")
            host = (source_host if isinstance(source_host, str) else
                    source_host.get("name", "sensor")).casefold()
            if not HOSTNAME.fullmatch(host):
                host = "sensor"
            # Preserve the original text as one indexable record.
            text = message.replace("\r", " ").replace("\n", " ")
            yield f"data/{host}/syslog.log", f"{stamp} {host} {text}"


def _windows_fidelity(record: dict) -> tuple[str, str]:
    from .dedale_windows import native_windows_fields

    path, xml = _windows(record)
    event = ET.fromstring(xml)
    data = event.find("EventData")
    if data is None:
        raise ValueError("Winlogbeat event lost its EventData container")
    current = {item.get("Name", "").casefold(): item for item in data}
    for key, value in native_windows_fields(record).items():
        if value is None:
            continue
        node = current.get(key.casefold())
        if node is None:
            node = ET.SubElement(data, "Data", Name=key)
            current[key.casefold()] = node
        node.text = INVALID_XML.sub("\ufffd", str(value))
    return path, ET.tostring(event, encoding="unicode")


def _audit_fidelity(record: dict) -> tuple[str, dict]:
    from .dedale_audit import normalized_audit_record

    path, legacy = _audit(record)
    enriched = normalized_audit_record(record)
    if enriched["hostname"].casefold() != legacy["hostname"]:
        raise ValueError("Auditbeat enrichment would change the original host")
    return path, enriched


def _labelled_host(path: Path, start: float, end: float, *, fidelity: bool = False):
    formatters = {"windows": _windows_fidelity, "linux": _audit_fidelity} if fidelity else {
        "windows": _windows, "linux": _audit,
    }
    with ZipFile(path) as archive:
        for source, member in LABEL_MEMBERS.items():
            formatter = formatters[source]
            with archive.open(member) as entries:
                for raw in entries:
                    if not raw.strip():
                        continue
                    event = json.loads(raw)
                    if in_window(_utc_seconds(event["@timestamp"]), start, end):
                        yield formatter(event)


def _verify_derivative(original: Path, stage: Path) -> None:
    for scene in SCOPES:
        source = original / "blind" / scene
        derived = stage / scene
        if (source / "Label_Index.json").read_bytes() != (derived / "Label_Index.json").read_bytes():
            raise ValueError(f"Fidelity export changed the frozen index: {scene}")
        truth = f"{scene}.json"
        if (original / "truth" / truth).read_bytes() != (stage / truth).read_bytes():
            raise ValueError(f"Fidelity export changed the frozen truth: {scene}")
        files = {item.relative_to(source) for item in source.rglob("*") if item.is_file()}
        if files != {item.relative_to(derived) for item in derived.rglob("*") if item.is_file()}:
            raise ValueError(f"Fidelity export changed the frozen file set: {scene}")
        for relative in files:
            name = relative.name
            if name.startswith("windows_event_") or name == "ecar.json":
                continue
            if (source / relative).read_bytes() != (derived / relative).read_bytes():
                raise ValueError(f"Fidelity export changed unrelated telemetry: {scene}/{relative}")


def build_holdout(root: Path, hashes: dict, *, fidelity_from: Path | None = None) -> dict:
    if fidelity_from == root:
        raise ValueError("Build the fidelity fixture in a separate output root")
    for subfolder in ("blind", "truth"):
        (root / subfolder).mkdir(parents=True, exist_ok=True)
    for scene in SCOPES:
        if (root / "blind" / scene).exists() or (root / "truth" / f"{scene}.json").exists():
            raise FileExistsError(f"Choose a new output root: {root}")
    raw = (fidelity_from or root) / "raw"
    counts = {}
    with TemporaryDirectory(dir=root) as scratch:
        stage = Path(scratch)
        for scene, (_day, begin, finish, local_logs) in SCOPES.items():
            start, end = _utc_seconds(begin), _utc_seconds(finish)
            target = stage / scene
            index = {}
            flows = list(_connections(raw / f"{scene}-conn_labeled.csv", start, end))
            write_records(target, "data/sensor/conn.json", scene, index, flows, _json)
            for stream in CONTEXT_STREAMS:
                path = raw / f"{scene}-{stream}.log"
                if not path.exists():
                    continue
                rows = [(row, "unjudged") for row in _tsv(path)
                        if "ts" in row and in_window(float(row["ts"]), start, end)]
                write_records(target, f"data/sensor/{stream}.json", scene, index, rows, _json)
            hosts = defaultdict(list)
            if local_logs:
                for path, event in _labelled_host(raw / "system_labels.zip", start, end,
                                                  fidelity=fidelity_from is not None):
                    hosts[path].append((event, "positive"))
            for member in local_logs:
                for path, event in _syslog(raw / f"{scene}-{member}", start, end):
                    hosts[path].append((event, "unjudged"))
            for path, rows in sorted(hosts.items()):
                serializer = _json if path.endswith(".json") else str
                write_records(target, path, scene, index, rows, serializer)
            if not flows:
                raise ValueError(f"No published flows in selected scope: {scene}")
            positives = [key for key, (_loc, label) in index.items() if label == "positive"]
            negatives = [key for key, (_loc, label) in index.items() if label == "negative"]
            (target / "Label_Index.json").write_text(
                json.dumps({key: loc for key, (loc, _label) in index.items()}), encoding="utf-8",
            )
            truth = {
                "source": [SETUP_SOURCE,
                           "https://entrepot.recherche.data.gouv.fr/dataset.xhtml?persistentId=doi:10.57745/Y5JLDG"],
                "source_sha256": {"system_labels.zip": LABEL_SHA256, **hashes[scene]},
                "label_method": "Publisher class 1 is positive; flow class 0 is negative; flow class 2 and supplementary context remain unjudged.",
                "notes": [
                    "Windowing is by fixed published campaign day and interval prior to any detector run.",
                    "Endpoint class 1 anchors are included; full Winlogbeat and Auditbeat normal traffic is not sampled.",
                    "Endpoints and network are from the same enterprise testbed and UTC scope.",
                    "This fixture is for offline directional evaluation, with metrics scoped to its labeled records.",
                ],
                "positive_ids": positives,
                "negative_ids": negatives,
            }
            (stage / f"{scene}.json").write_text(json.dumps(truth, indent=2) + "\n",
                                                   encoding="utf-8")
            counts[scene] = len(index)
        if fidelity_from is not None:
            _verify_derivative(fidelity_from, stage)
        for scene in SCOPES:
            (stage / scene).replace(root / "blind" / scene)
            (stage / f"{scene}.json").replace(root / "truth" / f"{scene}.json")
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sources-only", action="store_true")
    mode.add_argument("--fidelity-from", type=Path, help="Reuse a frozen fixture's verified raw files")
    args = parser.parse_args()
    root = args.root.resolve()
    original = args.fidelity_from.resolve() if args.fidelity_from else None
    hashes = load_frozen_sources(original) if original else prepare_sources(root)
    if args.sources_only:
        print(json.dumps({scene: len(items) for scene, items in hashes.items()}))
        return
    print(json.dumps(build_holdout(root, hashes, fidelity_from=original), indent=2))


if __name__ == "__main__":
    main()

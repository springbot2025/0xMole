"""Official record positioning, minimal field mapping, and a SQLite evidence store."""
from __future__ import annotations

import importlib.util
import json
import sqlite3
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from .models import Event


@lru_cache(maxsize=1)
def _official_loader():
    root = Path(__file__).resolve().parents[1]
    paths = [root / "参赛者初始Docker" / "参赛者初始Docker" / "submission_agent" / "runner.py",
             root / "参赛者初始Docker" / "submission_agent" / "runner.py"]
    source = next((p for p in paths if p.is_file()), None)
    if source is None:
        raise FileNotFoundError("official submission_agent/runner.py is required for record positioning")
    spec = importlib.util.spec_from_file_location("mole_official_loader", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _timestamp(value) -> str | None:
    try:
        if isinstance(value, (int, float)):
            stamp = datetime.fromtimestamp(value, timezone.utc)
        elif isinstance(value, str):
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        else:
            return None
        return stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if stamp.tzinfo else None
    except (ValueError, OverflowError, OSError):
        return None


def _text(value) -> str | None:
    return value if isinstance(value, str) and value else None


def _fields(record: dict, suffix: str) -> dict:
    # Keep large source bodies only in SQLite, not in every downstream engine input.
    flat = {k: v for k, v in record.items()
            if k != "raw_text" and isinstance(v, (str, int, float, bool, type(None)))}
    if suffix == ".xml":
        element = ET.fromstring(record["raw_text"])
        system = element.find("{*}System")
        data = element.find("{*}EventData")
        flat = {child.attrib["Name"]: child.text or "" for child in data} if data is not None else {}
        flat.update(EventID=int(system.findtext("{*}EventID")),
                    Computer=system.findtext("{*}Computer"),
                    Channel=system.findtext("{*}Channel"))
        created = system.find("{*}TimeCreated")
        flat["UtcTime"] = created.get("SystemTime") if created is not None else None
        flat.setdefault("Image", flat.get("NewProcessName") or flat.get("Application"))
        flat.setdefault("DestinationIp", flat.get("DestAddress"))
    elif "timestamp_ms" in record:
        properties = record.get("properties", {})
        obj, action = record.get("object"), record.get("action")
        process_create = obj == "PROCESS" and action == "CREATE"
        process_end = obj == "PROCESS" and action == "TERMINATE"
        flow = obj == "FLOW" and action == "CONNECT"
        flat.update(Computer=record.get("hostname"),
                    UtcTime=_timestamp(record["timestamp_ms"] / 1000),
                    EventID=1 if process_create else 5 if process_end else 3 if flow else None,
                    CommandLine=properties.get("command_line"), Image=properties.get("image_path"),
                    ParentImage=properties.get("parent_image_path"),
                    DestinationIp=properties.get("dst_ip"), DestinationPort=properties.get("dst_port"))
        # objectID identifies a process only for PROCESS records; a FLOW objectID is a connection.
        flat["ProcessGuid"] = record.get("objectID") if process_create or process_end else None
        flat["ParentProcessGuid"] = record.get("actorID") if process_create else None
    elif "ts" in record:
        flat["UtcTime"] = _timestamp(record["ts"])
        flat["DestinationIp"] = record.get("id.resp_h")
        # Zeek UID does not identify a host process; do not invent ProcessGuid.
    return flat


def load_scenario(path: Path, db_path: Path) -> list[Event]:
    """Load indexed A1 formats using the official loader; never read Label.json."""
    path = Path(path).resolve()
    official = _official_loader()
    grouped = {}
    for physical_id, entry in official._iter_index(path / "Label_Index.json"):
        grouped.setdefault(entry["filepath"], []).append((physical_id, entry["linenumber"]))
    events = []

    def rows():
        for filepath, entries in grouped.items():
            target = official._resolve_data_path({"filepath": filepath}, path / "data")
            suffix = target.suffix.lower()
            if suffix not in {".json", ".jsonl", ".xml", ".log", ".bash_history"}:
                raise ValueError(f"unsupported log format: {filepath}")
            cache = {}  # Official whole-file caches are released at the next file.
            for physical_id, line in entries:
                if line < 1:
                    raise ValueError(f"invalid 1-based linenumber: {physical_id}")
                original = official._record_at(target, line, cache)
                if suffix == ".jsonl":  # Official starter treats .jsonl as one text line.
                    original = json.loads(original["raw_text"])
                flat = _fields(original, suffix)
                hostname = _text(flat.get("Computer"))
                guid = _text(flat.get("ProcessGuid"))
                parent = _text(flat.get("ParentProcessGuid"))
                event_id = flat.get("EventID")
                kind = "process" if event_id in (1, 4688) else "network" if event_id in (3, 5156) else "other"
                event = Event(
                    physical_id=physical_id, filepath=filepath, linenumber=line,
                    timestamp=_timestamp(flat.get("UtcTime") or original.get("timestamp")),
                    hostname=hostname, process_key=f"{hostname}:{guid}" if hostname and guid else None,
                    parent_process_key=f"{hostname}:{parent}" if hostname and parent else None,
                    event_type=kind, command_line=_text(flat.get("CommandLine")),
                    dst_ip=_text(flat.get("DestinationIp")), raw=flat,
                )
                events.append(event)
                # Shallow serialization; preserve the original JSON/XML/text only on disk.
                payload = json.dumps({**vars(event), "raw": original}, ensure_ascii=False)
                yield (physical_id, filepath, line, event.timestamp, hostname,
                       event.process_key, kind, payload)
            cache.clear()

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute("CREATE TABLE IF NOT EXISTS events "
                           "(physical_id TEXT PRIMARY KEY, filepath TEXT NOT NULL, "
                           "linenumber INTEGER NOT NULL, timestamp TEXT, hostname TEXT, "
                           "process_key TEXT, event_type TEXT NOT NULL, event_json TEXT NOT NULL)")
        connection.execute("DELETE FROM events")
        connection.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows())
        connection.execute("CREATE INDEX IF NOT EXISTS event_process ON events(process_key)")
    return events

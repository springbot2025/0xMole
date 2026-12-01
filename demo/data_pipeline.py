"""Small JSONL-only loader with original ID/location preservation and SQLite indexing."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .models import Event


def _timestamp(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if stamp.tzinfo is None:
        return None
    return stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _text(value) -> str | None:
    return value if isinstance(value, str) and value else None


def load_scenario(path: Path, db_path: Path) -> list[Event]:
    """Read one scenario. This demo supports indexed JSONL, not the full contest formats."""
    path = Path(path).resolve()
    index = json.loads((path / "Label_Index.json").read_text(encoding="utf-8"))
    data_root = (path / "data").resolve()
    cache: dict[Path, list[str]] = {}
    events = []
    for physical_id, entry in index.items():
        filepath, line = entry["filepath"], entry["linenumber"]
        if line < 1:
            raise ValueError(f"invalid 1-based linenumber: {physical_id}")
        target = (path / filepath).resolve()
        if not target.is_relative_to(data_root):
            raise ValueError(f"indexed path escapes scenario data directory: {physical_id}")
        if target not in cache:
            cache[target] = target.read_text(encoding="utf-8").splitlines()
        try:
            raw = json.loads(cache[target][line - 1])
        except (IndexError, json.JSONDecodeError) as error:
            raise ValueError(f"cannot read {physical_id} at {filepath}:{line}") from error
        hostname = _text(raw.get("Computer"))
        guid, parent_guid = _text(raw.get("ProcessGuid")), _text(raw.get("ParentProcessGuid"))
        event_id = raw.get("EventID")
        event_type = "process" if event_id == 1 else "network" if event_id == 3 else "other"
        events.append(Event(
            physical_id=physical_id, filepath=filepath, linenumber=line,
            timestamp=_timestamp(raw.get("UtcTime")), hostname=hostname,
            process_key=f"{hostname}:{guid}" if hostname and guid else None,
            parent_process_key=f"{hostname}:{parent_guid}" if hostname and parent_guid else None,
            event_type=event_type, command_line=_text(raw.get("CommandLine")),
            dst_ip=_text(raw.get("DestinationIp")), raw=raw,
        ))
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS events "
                           "(physical_id TEXT PRIMARY KEY, filepath TEXT NOT NULL, "
                           "linenumber INTEGER NOT NULL, timestamp TEXT, hostname TEXT, "
                           "process_key TEXT, event_type TEXT NOT NULL, event_json TEXT NOT NULL)")
        connection.execute("DELETE FROM events")
        connection.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)", [
            (e.physical_id, e.filepath, e.linenumber, e.timestamp, e.hostname,
             e.process_key, e.event_type, json.dumps(asdict(e), ensure_ascii=False)) for e in events
        ])
        connection.execute("CREATE INDEX IF NOT EXISTS event_process ON events(process_key)")
    return events

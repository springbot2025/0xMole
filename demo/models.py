from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Event:
    physical_id: str
    filepath: str
    linenumber: int
    timestamp: str | None
    hostname: str | None
    process_key: str | None
    parent_process_key: str | None
    event_type: str
    command_line: str | None
    dst_ip: str | None
    raw: dict[str, Any]

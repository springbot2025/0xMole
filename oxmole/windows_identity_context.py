"""Corroborate a staged executable impersonating a core Windows process."""

from __future__ import annotations

import ntpath
import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


_CORE_NAMES = frozenset({"csrss", "lsass", "services", "smss", "svchost", "wininit", "winlogon"})
_CORE_LENGTHS = frozenset(map(len, _CORE_NAMES))
_USER_PATH = re.compile(
    r"[a-z]:\\(?:users\\(?:public|[^\\]+\\(?:desktop|documents|downloads|appdata\\(?:local|roaming)))"
    r"|windows\\temp|temp)\\[^<>\r\n\"|:*?]+\.exe"
)
_NATIVE_SHELL = re.compile(
    r"[a-z]:\\windows\\(?:system32|syswow64)\\"
    r"(?:cmd\.exe|windowspowershell\\v1\.0\\powershell\.exe)"
)
_GUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")


@dataclass(frozen=True, slots=True)
class WindowsIdentityFact:
    role: str
    host: str
    image: str
    guid: str
    actor_image: str = ""
    actor_pid: str = ""
    actor_guid: str = ""


def _path(value: str) -> str:
    value = value.strip().casefold().replace("/", "\\").removeprefix("\\??\\").removeprefix("\\\\?\\")
    return ntpath.normpath(value) if value else ""


def _guid(value: str) -> str:
    value = value.strip("{}")
    return value if _GUID.fullmatch(value) and value.strip("0-") else ""


def _impersonating_path(path: str) -> bool:
    if not _USER_PATH.fullmatch(path):
        return False
    name = ntpath.basename(path).removesuffix(".exe")
    if len(name) not in _CORE_LENGTHS:
        return False
    if name in _CORE_NAMES:
        return True
    return any(name[:index] + name[index + 1] + name[index] + name[index + 2:] in _CORE_NAMES
               for index in range(len(name) - 1))


def windows_identity_fact(event: Event) -> WindowsIdentityFact | None:
    if event.source != "windows" or event.event_id not in {"1", "7", "11"} or event.timestamp is None:
        return None
    fields = event.fields
    if (fields.get("provider") != "microsoft-windows-sysmon" and
            fields.get("channel") != "microsoft-windows-sysmon/operational"):
        return None
    host = fields.get("computer", "").strip().rstrip(".")
    if not host:
        return None
    image = _path(event.image)
    guid = _guid(event.process_guid)
    if event.event_id == "11":
        target = _path(event.target)
        if _impersonating_path(target):
            return WindowsIdentityFact("stage", host, target, guid, image, event.pid)
    elif guid and _impersonating_path(image):
        if event.event_id == "1":
            parent_guid = _guid(event.parent_guid)
            parent_image = _path(event.parent)
            if parent_guid and parent_guid != guid and event.ppid and _NATIVE_SHELL.fullmatch(parent_image):
                return WindowsIdentityFact("launch", host, image, guid, parent_image, event.ppid, parent_guid)
        elif _path(fields.get("imageloaded", "")) == image and fields.get("signed") in {"true", "false"}:
            role = "signed" if fields["signed"] == "true" else "unsigned"
            return WindowsIdentityFact(role, host, image, guid)
    return None


def _clock(entry: tuple[Observation, WindowsIdentityFact]) -> float:
    return entry[0].timestamp


def refine_windows_identity(records: list[tuple[Observation, WindowsIdentityFact]]) -> None:
    """Require an exact parent file write and a separate unsigned self-image record."""
    stages = defaultdict(list)
    events = defaultdict(list)
    for row, fact in records:
        if row.timestamp is None:
            continue
        if fact.role == "stage":
            stages[fact.host, fact.image].append((row, fact))
        else:
            events[fact.role, fact.host, fact.image, fact.guid].append((row, fact))
    for group in stages.values():
        group.sort(key=_clock)

    for (role, host, image, guid), launches in events.items():
        if role != "launch" or len(launches) != 1 or events.get(("signed", host, image, guid)):
            continue
        launch, process = launches[0]
        signatures = [row for row, _ in events.get(("unsigned", host, image, guid), ())
                      if launch.timestamp <= row.timestamp <= launch.timestamp + 20]
        if len(signatures) != 1:
            continue
        group = stages.get((host, image), ())
        first = bisect_left(group, launch.timestamp - 120, key=_clock)
        last = bisect_right(group, launch.timestamp, key=_clock)
        if last - first != 1:
            continue
        stage, witness = group[first]
        if stage.timestamp >= launch.timestamp:
            continue
        if (witness.guid, witness.actor_image, witness.actor_pid) != (
                process.actor_guid, process.actor_image, process.actor_pid):
            continue
        stage.corroborated_signals.append(("TA0005", 83, "shell-staged-core-process-impostor"))
        launch.corroborated_signals.append(("TA0005", 89, "staged-core-process-impostor-launched"))
        signatures[0].corroborated_signals.append(("TA0005", 85, "impersonating-process-image-observed-unsigned"))

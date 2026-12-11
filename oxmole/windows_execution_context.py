"""Link corroborated Windows execution and logon-script telemetry."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_WMIC = re.compile(r"^[a-z]:\\windows\\(?:system32|syswow64)\\wbem\\wmic\.exe$")
_REMOTE_FORMAT = re.compile(
    r"(?:^|\s)/format(?:\s*:\s*|\s+)[\"']?(https?://[^\s\"']+)"
)
_ORDINARY_CHILDREN = frozenset({
    "conhost.exe", "dllhost.exe", "rundll32.exe", "taskhostw.exe",
    "werfault.exe", "wmiadap.exe", "wmic.exe", "wmiprvse.exe",
})
_LOGON_VALUE = "userinitmprlogonscript"
_LOGON_SCRIPT_KEY = re.compile(
    r"(?:hkcu|hkey_current_user|(?:hku|hkey_users|\\registry\\user)\\s-\d+(?:-\d+)+)"
    rf"\\environment\\{_LOGON_VALUE}"
)
_TRANSIENT_SCRIPT = re.compile(
    r"(?:[a-z]:\\(?:windows\\temp|temp|users\\[^\\]+\\appdata\\local\\temp)|%(?:temp|tmp)%)"
    r"\\[^\r\n\"'<>|*?]+\.(?:bat|cmd|ps1|vbs|vbe|js|jse|wsf)"
)


@dataclass(frozen=True, slots=True)
class WindowsExecutionFact:
    family: str
    role: str
    guid: str
    pid: str
    image: str
    command: str = ""
    script: str = ""


def _path(value: str) -> str:
    return value.strip().casefold().replace("/", "\\").removeprefix("\\??\\").removeprefix("\\\\?\\")


def _guid(value: str) -> str:
    value = value.strip("{}")
    return value if _GUID.fullmatch(value) and value.strip("0-") else ""


def _remote_stylesheet(command: str) -> bool:
    match = _REMOTE_FORMAT.search(command)
    if not match:
        return False
    try:
        url = urlsplit(match[1])
        return bool(url.hostname and url.path.endswith((".xsl", ".xslt")))
    except ValueError:
        return False


def windows_execution_fact(event: Event) -> WindowsExecutionFact | None:
    if event.source != "windows" or not event.host or event.timestamp is None:
        return None
    fields = event.fields
    provider = fields.get("provider", "")
    sysmon = "sysmon" in provider or "sysmon" in fields.get("channel", "")
    security = "security-auditing" in provider or fields.get("channel") == "security"
    image = _path(event.image)
    process = _guid(event.process_guid)
    if (event.event_id == "13" and sysmon and process and image and
            fields.get("eventtype") == "setvalue" and
            _LOGON_SCRIPT_KEY.fullmatch(_path(event.target))):
        script = _path(fields.get("details", "").strip().strip('"').strip("'"))
        if _TRANSIENT_SCRIPT.fullmatch(script):
            return WindowsExecutionFact("logon-script", "write", process, event.pid, image, script=script)
    if not (event.event_id == "1" and sysmon or event.event_id == "4688" and security):
        return None
    if event.event_id == "1" and not process:
        return None
    parent = _path(event.parent)
    parent_guid = _guid(event.parent_guid)
    if (sysmon and event.event_id == "1" and parent_guid and _WMIC.fullmatch(parent) and
            image.endswith((".exe", ".com")) and image.rsplit("\\", 1)[-1] not in _ORDINARY_CHILDREN):
        return WindowsExecutionFact("stylesheet", "child", parent_guid, event.pid, parent)
    command = event.command.strip()
    if not command or not event.pid:
        return None
    role = "launch" if event.event_id == "1" else "mirror"
    if _WMIC.fullmatch(image) and _remote_stylesheet(command):
        return WindowsExecutionFact("stylesheet", role, process, event.pid, image, command)
    if (image.rsplit("\\", 1)[-1] == "reg.exe" and
            re.search(r"(?:^|\s)add(?:\s|$)", command) and
            re.search(rf"\b{_LOGON_VALUE}\b", command) and "\\environment" in command):
        return WindowsExecutionFact("logon-script", role, process, event.pid, image, command)
    return None


def _timestamp(item: tuple[Observation, WindowsExecutionFact]) -> float:
    return item[0].timestamp


def _near(items: list[tuple[Observation, WindowsExecutionFact]], first: float,
          last: float) -> list[tuple[Observation, WindowsExecutionFact]]:
    start = bisect_left(items, first, key=_timestamp)
    end = bisect_right(items, last, key=_timestamp)
    return items[start:end] if end - start <= 32 else []


def _supports(fact: WindowsExecutionFact, other: WindowsExecutionFact) -> bool:
    if other.image != fact.image:
        return False
    if other.role == "child":
        return True
    if other.role == "write" and other.script:
        return (not other.pid or other.pid == fact.pid) and other.script in _path(fact.command)
    return False


def refine_windows_execution(records: list[tuple[Observation, WindowsExecutionFact]]) -> None:
    """Promote only an exact source process, its action, and a mirrored creation."""
    launches: dict[tuple, list[tuple[Observation, WindowsExecutionFact]]] = defaultdict(list)
    actions: dict[tuple, list[tuple[Observation, WindowsExecutionFact]]] = defaultdict(list)
    mirrors: dict[tuple, list[tuple[Observation, WindowsExecutionFact]]] = defaultdict(list)
    for row, fact in records:
        if row.timestamp is None:
            continue
        if fact.role == "mirror":
            mirrors[fact.family, row.host, fact.pid, fact.image, fact.command].append((row, fact))
        elif fact.role == "launch":
            launches[fact.family, row.host, fact.guid].append((row, fact))
        else:
            actions[fact.family, row.host, fact.guid].append((row, fact))
    for group in actions.values():
        group.sort(key=_timestamp)
    for group in mirrors.values():
        group.sort(key=_timestamp)
    selected = {}
    for key, candidates in launches.items():
        events = actions.get(key)
        identities = {(fact.pid, fact.image, fact.command) for _, fact in candidates}
        if not events or len(identities) != 1:
            continue
        launch, fact = min(candidates, key=_timestamp)
        observations = _near(events, launch.timestamp - 1, launch.timestamp + 15)
        witnesses = [row for row, other in observations if _supports(fact, other)]
        if not witnesses:
            continue
        stylesheet = fact.family == "stylesheet"
        tactic = "TA0005" if stylesheet else "TA0003"
        name = "remote-stylesheet" if stylesheet else "transient-logon-script"
        selected[launch.ident] = (launch, tactic, 88, f"exact-{name}-launch")
        for row in sorted(witnesses, key=lambda event: abs(event.timestamp - launch.timestamp))[:2]:
            selected[row.ident] = (row, tactic, 92, f"exact-{name}-action")
        identity = (fact.family, launch.host, fact.pid, fact.image, fact.command)
        mirrored = _near(mirrors.get(identity, []), launch.timestamp - 2, launch.timestamp + 2)
        if mirrored:
            row, _ = min(mirrored, key=lambda item: abs(item[0].timestamp - launch.timestamp))
            selected[row.ident] = (row, tactic, 85, f"exact-{name}-mirrored-launch")
    for row, tactic, score, reason in selected.values():
        row.corroborated_signals.append((tactic, score, reason))

"""Join observed executable staging, scheduled start, and a sensitive effect."""

from __future__ import annotations

import ntpath
import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING
from xml.etree import ElementTree

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_WRITABLE_EXE = re.compile(
    r"[a-z]:\\(?:users\\(?:public|[^\\]+\\(?:downloads|desktop|appdata\\local\\temp))"
    r"|windows\\temp|temp)\\[^\r\n\"<>|*?]+\.exe"
)
_SCHEDULER = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\(?:taskeng|taskhost|taskhostw)\.exe")
_PROTECTED_PROCESS = re.compile(r"[a-z]:\\windows\\system32\\lsass\.exe")
_INSTALLER_WRITERS = frozenset({
    "msiexec.exe", "trustedinstaller.exe", "tiworker.exe", "setuphost.exe",
    "setupplatform.exe", "dism.exe",
})
_RECURRING_TRIGGER = frozenset({"logontrigger", "boottrigger", "sessionstatechangetrigger"})


@dataclass(frozen=True, slots=True)
class WindowsChainFact:
    role: str
    host: str
    image: str
    guid: str = ""
    installer: bool = False


def _path(value: str) -> str:
    path = value.strip().casefold().replace("/", "\\").removeprefix("\\??\\").removeprefix("\\\\?\\")
    return ntpath.normpath(path) if path else ""


def _guid(value: str) -> str:
    value = value.strip("{}")
    return value if _GUID.fullmatch(value) and value.strip("0-") else ""


def _node_name(element: ElementTree.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _enabled(element: ElementTree.Element) -> bool:
    return all((child.text or "").strip() not in {"false", "0"}
               for child in element if _node_name(child) == "enabled")


def _configured_executable(xml: str) -> str:
    if not xml or len(xml) > 8192 or "<!" in xml:
        return ""
    try:
        task = ElementTree.fromstring(xml)
    except (ElementTree.ParseError, ValueError):
        return ""
    if _node_name(task) != "task":
        return ""
    sections = {_node_name(child): child for child in task}
    settings = sections.get("settings")
    if settings is not None and not _enabled(settings):
        return ""
    triggers = sections.get("triggers")
    if triggers is None or not any(_node_name(trigger) in _RECURRING_TRIGGER and _enabled(trigger)
                                   for trigger in triggers):
        return ""
    actions = sections.get("actions")
    if actions is None or len(actions) != 1 or _node_name(actions[0]) != "exec":
        return ""
    commands = [(child.text or "") for child in actions[0] if _node_name(child) == "command"]
    return _path(commands[0].strip().strip('"')) if len(commands) == 1 else ""


def _reads_process(fields: dict[str, str]) -> bool:
    value = fields.get("grantedaccess", "")
    if not value or len(value) > 18:
        return False
    try:
        mask = int(value, 16 if value.startswith("0x") else 10)
        return bool(mask > 0 and mask & 0x10)
    except ValueError:
        return False


def windows_chain_fact(event: Event) -> WindowsChainFact | None:
    if (event.source != "windows" or event.timestamp is None or
            event.event_id not in {"1", "7", "10", "11", "4698", "4702"}):
        return None
    fields = event.fields
    # Join on the complete Computer name. A short name can be shared by hosts
    # in different domains or by isolated collectors.
    host = fields.get("computer", "").strip().rstrip(".")
    if not host:
        return None
    provider = fields.get("provider", "")
    channel = fields.get("channel", "")
    if event.event_id in {"4698", "4702"} and ("security-auditing" in provider or channel == "security"):
        task = _configured_executable(fields.get("taskcontentnew") or fields.get("taskcontent", ""))
        return WindowsChainFact("configured", host, task) if _WRITABLE_EXE.fullmatch(task) else None
    if "sysmon" not in provider and "sysmon" not in channel:
        return None
    image = _path(event.image)
    if event.event_id == "11":
        target = _path(event.target)
        if not image or not _WRITABLE_EXE.fullmatch(target):
            return None
        writer = image.rsplit("\\", 1)[-1]
        return WindowsChainFact("stage", host, target,
                               installer=writer in _INSTALLER_WRITERS or image == target)
    guid = _guid(event.process_guid)
    if not guid or not _WRITABLE_EXE.fullmatch(image):
        return None
    if event.event_id == "1":
        if (_SCHEDULER.fullmatch(_path(event.parent)) and
                fields.get("integritylevel") in {"high", "system"}):
            return WindowsChainFact("launch", host, image, guid)
    elif event.event_id == "10":
        if _PROTECTED_PROCESS.fullmatch(_path(event.target)) and _reads_process(fields):
            return WindowsChainFact("sensitive-access", host, image, guid)
    elif event.event_id == "7":
        if (fields.get("signed") == "true" and fields.get("signaturestatus") == "valid" and
                _path(fields.get("imageloaded", "")) == image):
            return WindowsChainFact("signed-image", host, image, guid)
    return None


def _stamp(entry: tuple[Observation, WindowsChainFact]) -> float:
    return entry[0].timestamp


def _within(group: list[tuple[Observation, WindowsChainFact]], first: float,
            last: float) -> list[tuple[Observation, WindowsChainFact]]:
    left = bisect_left(group, first, key=_stamp)
    right = bisect_right(group, last, key=_stamp)
    return group[left:right] if right - left <= 64 else []


def refine_windows_chains(records: list[tuple[Observation, WindowsChainFact]]) -> None:
    """Recover an exact original stage only after the same image's corroborated effect."""
    seen: dict[tuple, list[tuple[Observation, WindowsChainFact]]] = defaultdict(list)
    launches = []
    for row, fact in records:
        if row.timestamp is None:
            continue
        if fact.role == "launch":
            launches.append((row, fact))
        else:
            seen[fact.role, fact.host, fact.image, fact.guid].append((row, fact))
    for group in seen.values():
        group.sort(key=_stamp)
    selected = {}
    for launch, fact in launches:
        lifetime = (fact.host, fact.image, fact.guid)
        if seen.get(("signed-image", *lifetime)):
            continue
        effects = _within(seen.get(("sensitive-access", *lifetime), []),
                          launch.timestamp, launch.timestamp + 40)
        if not effects:
            continue
        artifact = (fact.host, fact.image, "")
        configurations = _within(seen.get(("configured", *artifact), []),
                                 launch.timestamp - 1800, launch.timestamp)
        if len(configurations) != 1:
            continue
        configuration, _ = configurations[0]
        staging = _within(seen.get(("stage", *artifact), []),
                          configuration.timestamp - 900, launch.timestamp)
        if len(staging) != 1:
            continue
        stage, writer = staging[0]
        if writer.installer or stage.timestamp > configuration.timestamp:
            continue
        selected[stage.ident] = (stage, "TA0003", 82, "exact-staged-image-with-corroborated-sensitive-effect")
        selected[configuration.ident] = (configuration, "TA0003", 89, "exact-scheduled-configuration-for-staged-image")
        selected[launch.ident] = (launch, "TA0003", 85, "exact-scheduled-launch-of-staged-image")
        for effect, _ in effects[:2]:
            selected[effect.ident] = (effect, "TA0006", 90, "exact-protected-process-read-by-staged-image")
    for row, tactic, confidence, reason in selected.values():
        row.corroborated_signals.append((tactic, confidence, reason))

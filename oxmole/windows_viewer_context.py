"""Correlate a help document open with independently suspicious child telemetry."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_NATIVE_VIEWER = re.compile(r"[a-z]:\\windows\\(?:(?:system32|syswow64)\\)?hh\.exe")
_NATIVE_SHELL = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\cmd\.exe")
_DOCUMENT = re.compile(
    r'^\s*(?:"[^"\r\n]+"|[^\s"]+)\s+(?:"([^"\r\n]+\.chm)"|([^"\r\n;&|<>]+\.chm))\s*$'
)
_UNTRUSTED_PATH = re.compile(
    r"^[a-z]:\\(?:users\\(?!default\\)[^\\]+\\(?:desktop|downloads|appdata)|windows\\temp|temp)\\"
)
_NATIVE_COPY_SOURCE = (
    r"(?:[a-z]:[\\/]windows|%(?:windir|systemroot)%)[\\/](?:system32|syswow64)"
    r"[\\/][a-z0-9._-]+\.exe"
)
_TEMP_EXECUTABLE = r"%{1,2}(?:temp|tmp)%{1,2}[\\/][a-z0-9._-]+\.exe"
_COPY_AND_LAUNCH = re.compile(
    rf'^\s*(?:"[^"\r\n]+"|[^\s"]+)\s+(?:/[dqs]\s+)*/c\s*"?\s*copy\s+(?:/[ybv]\s+)*'
    rf'"?(?P<source>{_NATIVE_COPY_SOURCE})"?\s+"?(?P<target>{_TEMP_EXECUTABLE})"?'
    rf'\s*(?:>\s*nul:?\s*)?&&\s*"?(?P<launch>{_TEMP_EXECUTABLE})"?(?=\s|$)'
)


@dataclass(frozen=True, slots=True)
class ViewerFact:
    role: str
    viewer_guid: str
    viewer_image: str


def _path(value: str) -> str:
    return value.strip().casefold().replace("/", "\\").removeprefix("\\??\\").removeprefix("\\\\?\\")


def _guid(value: str) -> str:
    value = value.strip("{}")
    return value if _GUID.fullmatch(value) and value.strip("0-") else ""


def _untrusted_document(command: str) -> bool:
    match = _DOCUMENT.match(command)
    if not match:
        return False
    document = match[1] or match[2]
    path = _path(document)
    if _UNTRUSTED_PATH.match(path) or re.match(r"^\\\\[a-z0-9.-]+\\[^\\]+\\", path):
        return True
    if document.startswith(("http://", "https://")) and not any(char.isspace() for char in document):
        try:
            return bool(urlsplit(document).hostname)
        except ValueError:
            return False
    return False


def _stages_executable(command: str) -> bool:
    match = _COPY_AND_LAUNCH.match(command)
    if not match:
        return False
    source, target, launch = (_path(match[name]) for name in ("source", "target", "launch"))
    return target == launch and source.rsplit("\\", 1)[-1] != target.rsplit("\\", 1)[-1]


def windows_viewer_fact(event: Event) -> ViewerFact | None:
    if (event.source != "windows" or event.event_id != "1" or not event.host or
            event.timestamp is None or "sysmon" not in (
                event.fields.get("provider", "") + " " + event.fields.get("channel", ""))):
        return None
    image = _path(event.image)
    guid = _guid(event.process_guid)
    if guid and _NATIVE_VIEWER.fullmatch(image) and _untrusted_document(event.command):
        return ViewerFact("document", guid, image)
    parent = _path(event.parent)
    parent_guid = _guid(event.parent_guid)
    if (guid and parent_guid and guid != parent_guid and _NATIVE_SHELL.fullmatch(image) and
            _NATIVE_VIEWER.fullmatch(parent) and _stages_executable(event.command)):
        return ViewerFact("child", parent_guid, parent)
    return None


def refine_windows_viewer(records: list[tuple[Observation, ViewerFact]]) -> None:
    document_openings = defaultdict(list)
    children = defaultdict(list)
    for row, fact in records:
        if row.timestamp is None:
            continue
        key = (row.host, fact.viewer_guid, fact.viewer_image)
        group = document_openings if fact.role == "document" else children
        group[key].append(row)
    for key, viewers in document_openings.items():
        if len(viewers) != 1 or not 1 <= len(children[key]) <= 8:
            continue
        viewer = viewers[0]
        matches = [child for child in children[key] if 0 <= child.timestamp - viewer.timestamp <= 5]
        if not matches:
            continue
        reason = "exact-untrusted-help-document-with-executable-staging-child"
        viewer.corroborated_signals.append(("TA0002", 87, reason))
        for child in sorted(matches, key=lambda row: row.timestamp)[:2]:
            child.corroborated_signals.append(("TA0002", 92, reason))

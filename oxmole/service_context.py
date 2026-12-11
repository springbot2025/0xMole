"""Identify newly staged Windows services from correlated record evidence."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


SERVICE_KEY = re.compile(r"(?:^|\\)system\\(?:currentcontrolset|controlset\d{3})\\services\\([^\\]+)(?:\\([^\\]+))?$")
EXE_PATH = re.compile(r"""^\s*["']?([a-z]:\\[^"']+?\.exe)(?=$|[\s"'])""")
SYSTEM_SUBDIRS = ("\\windows\\system32\\", "\\windows\\syswow64\\")
SCRIPT_WRITERS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
SERVICE_VALUES = {"", "imagepath", "start", "type", "objectname", "displayname", "errorcontrol"}
ServiceFact = tuple[str, str, str]


def _executable(value: str) -> str:
    match = EXE_PATH.match(value.replace("/", "\\"))
    return match[1] if match else ""


def service_fact(event: Event) -> ServiceFact | None:
    if not event.host or event.source not in {"windows", "ecar"}:
        return None
    if event.event_id in {"7045", "4697"}:
        fields = event.fields
        image = _executable(fields.get("imagepath") or fields.get("servicefilename") or event.image)
        start = fields.get("starttype") or fields.get("servicestarttype", "")
        if image[2:].startswith(SYSTEM_SUBDIRS) and start in {"auto start", "auto", "2", "0x2"}:
            return "install", image, ""
    if event.event_id in {"12", "13"}:
        match = SERVICE_KEY.search(event.target)
        if match and (match[2] or "") in SERVICE_VALUES:
            image = _executable(event.fields.get("details", "")) if match[2] == "imagepath" else ""
            return "registry", match[1], image
    is_create = event.event_id == "11" or (event.object_type == "file" and event.action == "create")
    if is_create and event.image.rsplit("\\", 1)[-1] in SCRIPT_WRITERS:
        target = _executable(event.target)
        if target[2:].startswith(SYSTEM_SUBDIRS):
            return "staging", target, ""
    is_launch = event.event_id in {"1", "4688"} or (
        event.object_type == "process" and event.action == "create"
    )
    if is_launch and event.parent.rsplit("\\", 1)[-1] == "services.exe":
        binary = _executable(event.image)
        if binary[2:].startswith(SYSTEM_SUBDIRS):
            fields = event.fields
            missing_metadata = all(
                key in fields and fields[key].strip() in {"", "-", "n/a", "unknown"}
                for key in ("company", "originalfilename", "description")
            )
            unattributed = missing_metadata and fields.get("integritylevel") == "system"
            return "launch", binary, "unattributed" if unattributed else ""
    return None


def refine_services(records: list[tuple[Observation, ServiceFact]]) -> None:
    by_role: dict[tuple[str, str, str], list[tuple[Observation, str]]] = defaultdict(list)
    for row, (role, identity, detail) in records:
        if row.timestamp is not None:
            by_role[role, row.host, identity].append((row, detail))
    for row, (role, binary, _) in records:
        if role != "install" or row.timestamp is None:
            continue
        staged = [
            event for event, _ in by_role["staging", row.host, binary]
            if 0 <= row.timestamp - event.timestamp <= 15 * 60
        ]
        launched = [
            (event, detail) for event, detail in by_role["launch", row.host, binary]
            if 0 <= event.timestamp - row.timestamp <= 30 * 60
        ]
        if not launched:
            continue
        name = next((key[-1] for key in row.keys if key[0] == "service-name"), "")
        registry = [
            (event, detail) for event, detail in by_role["registry", row.host, name]
            if abs(row.timestamp - event.timestamp) <= 15
        ]
        unattributed = any(detail == "unattributed" for _, detail in launched)
        corroborated_image = any(image == binary for _, image in registry)
        if not staged and not (unattributed and corroborated_image):
            continue
        reason = ("staged-binary-registered-as-automatic-service" if staged
                  else "unattributed-privileged-automatic-service")
        row.signals.append(("TA0003", 91 if staged else 83, reason))
        for event in sorted(staged, key=lambda item: -item.timestamp)[:3]:
            event.signals.append(("TA0003", 81, "script-staged-new-service-binary"))
        for event, _ in sorted(launched, key=lambda item: item[0].timestamp)[:4]:
            event.signals.append(("TA0003", 87 if staged else 83, "new-automatic-service-launch"))
        for event, _ in sorted(registry, key=lambda item: abs(row.timestamp - item[0].timestamp))[:10]:
            event.signals.append(("TA0003", 82, "new-automatic-service-registry-evidence"))

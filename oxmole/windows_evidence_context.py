"""Corroborate sensitive Windows activity using independent observed records."""

from __future__ import annotations

import re
import shlex
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING
from xml.etree import ElementTree

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_LSASS_DUMP = re.compile(r"lsass(?:[-_.][a-z0-9_.-]{1,50})?\.(?:dmp|mdmp|dump)")
_HOST = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*")
_TASK_PATH_PROHIBITED = frozenset('*?<>|":\r\n')
_ACTIONS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"})
_WRITABLE = re.compile(
    r"\\(?:temp|downloads|appdata|users\\(?!default\\)[^\\]+)\\|%temp%|%userprofile%|%appdata%|%public%"
)
_UNC_PREFIX = r"\\\\(?:\?\\unc\\)?[a-z0-9][a-z0-9.-]*\\[^\\\s\"']+\\"
_UNC_PATH = re.compile(r"^" + _UNC_PREFIX)
_UNC_ACTION_ARG = re.compile(
    r"(?<![\w\\:])" + _UNC_PREFIX + r"[^\r\n\"']*?\.(?:exe|dll|cmd|bat|ps1|vbs|js|hta)\b"
)


@dataclass(frozen=True, slots=True)
class MemoryFact:
    role: str
    guid: str
    image: str


@dataclass(frozen=True, slots=True)
class TaskFact:
    role: str
    path: str
    peer: str = ""
    actor: str = ""
    pid: str = ""
    risky_action: bool = False
    protected_system_shell: bool = False


def _path(value: str) -> str:
    return value.strip().replace("/", "\\").casefold().removeprefix("\\??\\").removeprefix("\\\\?\\")


def _leaf(value: str) -> str:
    return _path(value).rsplit("\\", 1)[-1]


def _in_window(entries, first: float, last: float, *, stamp, limit: int = 256):
    start = bisect_left(entries, first, key=stamp)
    stop = bisect_right(entries, last, key=stamp)
    return entries[start:stop] if stop - start <= limit else []


def _row_time(row: Observation) -> float:
    return row.timestamp


def _task_time(entry: tuple[Observation, TaskFact]) -> float:
    return entry[0].timestamp


def memory_fact(event: Event) -> MemoryFact | None:
    """Read a native Sysmon process, access, or named dump fact."""
    if (event.source != "windows" or not event.host or event.timestamp is None or
            "sysmon" not in event.fields.get("provider", event.fields.get("channel", "")) or
            event.event_id not in {"1", "10", "11"}):
        return None
    guid = event.process_guid.strip("{}")
    image = _path(event.image)
    if not _GUID.fullmatch(guid) or not guid.strip("0-") or not image:
        return None
    if event.event_id == "1":
        return MemoryFact("launch", guid, image)
    if event.event_id == "11":
        return MemoryFact("dump", guid, image) if _LSASS_DUMP.fullmatch(_leaf(event.target)) else None
    if _leaf(event.target) != "lsass.exe":
        return None
    granted = event.fields.get("grantedaccess", "")
    try:
        mask = int(granted, 16 if granted.startswith("0x") else 10) if len(granted) <= 18 else 0
    except ValueError:
        return None
    return MemoryFact("access", guid, image) if mask > 0 and mask & 0x10 else None


def refine_memory(records: list[tuple[Observation, MemoryFact]]) -> None:
    """Join a protected process read to an observed dump from that process."""
    by_process: dict[tuple[str, str, str], dict[str, list[Observation]]] = defaultdict(
        lambda: defaultdict(list)
    )
    dump_processes = {(row.host, fact.guid, fact.image) for row, fact in records if fact.role == "dump"}
    for row, fact in records:
        process = (row.host, fact.guid, fact.image)
        if process in dump_processes and row.timestamp is not None:
            by_process[process][fact.role].append(row)
    for group in by_process.values():
        if not group["dump"] or not group["access"]:
            continue
        group["access"].sort(key=_row_time)
        group["launch"].sort(key=_row_time)
        selected = {}
        for dump in group["dump"]:
            reads = _in_window(group["access"], dump.timestamp - 15, dump.timestamp + 3,
                               stamp=_row_time)
            if not reads:
                continue
            selected[dump.ident] = (dump, 94, "protected-memory-dump-corroborated")
            for read in sorted(reads, key=lambda item: abs(item.timestamp - dump.timestamp))[:4]:
                selected[read.ident] = (read, 92, "protected-memory-read-with-observed-dump")
            first_read = reads[0].timestamp
            launches = _in_window(group["launch"], first_read - 900, first_read, stamp=_row_time)
            if launches:
                launch = launches[-1]
                selected[launch.ident] = (launch, 78, "corroborated-protected-memory-reader-launch")
        for row, confidence, reason in selected.values():
            row.corroborated_signals.append(("TA0006", confidence, reason))


def _task_path(value: str) -> str:
    value = value.strip().replace("/", "\\").casefold()
    parts = [part for part in value.split("\\") if part]
    if not parts or len(value) > 260 or set(value) & _TASK_PATH_PROHIBITED:
        return ""
    if any(part in {".", ".."} for part in parts):
        return ""
    return "\\" + "\\".join(parts)


def _remote_registration(command: str) -> tuple[str, str]:
    """Extract literal /s and /tn arguments from a logged process command."""
    try:
        tokens = shlex.split(command, posix=False)
    except ValueError:
        return "", ""
    if "/create" not in tokens:
        return "", ""
    switches = {}
    for index, token in enumerate(tokens[:-1]):
        if token in {"/s", "/tn"}:
            if token in switches:
                return "", ""
            switches[token] = tokens[index + 1].strip('"' + "'")
    peer = switches.get("/s", "").removeprefix("\\\\").rstrip(".")
    if not _HOST.fullmatch(peer) or peer == "localhost":
        return "", ""
    return peer, _task_path(switches.get("/tn", ""))


def _task_actions(xml: str) -> tuple[bool, bool]:
    if not xml or len(xml) > 8192 or "<!" in xml:
        return False, False
    try:
        definition = ElementTree.fromstring(xml)
    except (ElementTree.ParseError, ValueError):
        return False, False
    if definition.tag.rsplit("}", 1)[-1] != "task":
        return False, False
    principals: dict[str, str] = {}
    for section in definition:
        if section.tag.rsplit("}", 1)[-1] != "principals":
            continue
        for principal in section:
            if principal.tag.rsplit("}", 1)[-1] != "principal":
                continue
            for item in principal:
                if item.tag.rsplit("}", 1)[-1] == "userid" and item.text:
                    principals[principal.get("id", "")] = item.text.strip()
    risky = False
    protected_shell = False
    for actions in definition:
        if actions.tag.rsplit("}", 1)[-1] != "actions":
            continue
        context = actions.get("context", "")
        user = principals.get(context, "") if context or len(principals) != 1 else next(iter(principals.values()))
        system = user in {"s-1-5-18", "system", r"nt authority\system"}
        for action in actions:
            if action.tag.rsplit("}", 1)[-1] != "exec":
                continue
            fields = {item.tag.rsplit("}", 1)[-1]: item.text or "" for item in action}
            command = fields.get("command", "").strip().strip('"')
            if not command:
                continue
            args = fields.get("arguments", "")
            windows_command = command.replace("/", "\\")
            if (_WRITABLE.search(windows_command) or _UNC_PATH.match(windows_command) or
                    re.search(r"^https?://", command)):
                risky = True
            if _leaf(command) in _ACTIONS:
                windows_args = args.replace("/", "\\")
                if (_WRITABLE.search(windows_args) or _UNC_ACTION_ARG.search(windows_args) or
                        re.search(r"(?:^|[\s'\"=])https?://", args)):
                    risky = True
                protected_shell = protected_shell or (system and bool(args.strip()))
    return risky, protected_shell


def task_payload_risky(event: Event) -> bool:
    """Test actual Exec action fields, excluding XML schema URLs and metadata."""
    content = event.fields.get("taskcontentnew") or event.fields.get("taskcontent", "")
    return _task_actions(content)[0]


def _principal(value: str) -> str:
    return value.rsplit("\\", 1)[-1].split("@", 1)[0].strip()


def scheduled_task_fact(event: Event) -> TaskFact | None:
    if event.source != "windows" or not event.host or event.timestamp is None:
        return None
    fields = event.fields
    provider = fields.get("provider", "")
    channel = fields.get("channel", "")
    actor = _principal(event.user)
    if event.event_id in {"1", "4688"} and _leaf(event.image) == "schtasks.exe":
        if "sysmon" not in provider and "security-auditing" not in provider and channel != "security":
            return None
        peer, path = _remote_registration(event.command)
        if not path or peer.split(".", 1)[0] == event.host or not event.pid:
            return None
        return TaskFact("request", path, peer, actor, event.pid)
    if event.event_id not in {"4698", "4702", "106", "140"}:
        return None
    path = _task_path(fields.get("taskname", ""))
    if not path:
        return None
    if event.event_id in {"4698", "4702"} and channel == "security":
        content = fields.get("taskcontentnew") or fields.get("taskcontent", "")
        risky, system_shell = _task_actions(content)
        if risky or system_shell and path.startswith(r"\microsoft\windows" + "\\"):
            target_fqdn = fields.get("computer", "").rstrip(".")
            return TaskFact("definition", path, target_fqdn, actor,
                            risky_action=risky, protected_system_shell=system_shell)
    if event.event_id in {"106", "140"} and "taskscheduler" in (provider or channel):
        return TaskFact("registered", path)
    return None


def refine_scheduled_tasks(records: list[tuple[Observation, TaskFact]]) -> None:
    """Join remote task request, risky definition, and target-side registration."""
    by_task: dict[tuple[str, str], dict[str, list[tuple[Observation, TaskFact]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for row, fact in records:
        if row.timestamp is not None:
            host = fact.peer.split(".", 1)[0] if fact.role == "request" else row.host
            by_task[host, fact.path][fact.role].append((row, fact))
    selected: dict[str, tuple[Observation, int, str]] = {}
    for task in by_task.values():
        if not task["request"] or not task["definition"]:
            continue
        task["request"].sort(key=_task_time)
        task["registered"].sort(key=_task_time)
        for definition, metadata in task["definition"]:
            candidate_requests = _in_window(
                task["request"], definition.timestamp - 60, definition.timestamp + 2, stamp=_task_time,
            )
            requests = [(row, fact) for row, fact in candidate_requests
                        if (not metadata.peer or "." not in fact.peer or fact.peer == metadata.peer)
                        and (not fact.actor or not metadata.actor or fact.actor == metadata.actor)]
            keys = {(row.host, fact.pid) for row, fact in requests}
            if len(keys) != 1:
                continue
            confirmations = [row for row, _ in _in_window(
                task["registered"], definition.timestamp - 5, definition.timestamp + 5, stamp=_task_time,
            )]
            if not confirmations and not metadata.risky_action:
                continue
            for row, _ in sorted(requests, key=lambda pair: abs(pair[0].timestamp - definition.timestamp))[:2]:
                selected[row.ident] = (row, 89, "remote-task-request-with-target-confirmation")
            selected[definition.ident] = (definition, 91, "corroborated-remote-task-definition")
            for row in sorted(confirmations, key=lambda item: abs(item.timestamp - definition.timestamp))[:4]:
                selected[row.ident] = (row, 85, "corroborated-remote-task-registration")
    for row, confidence, reason in selected.values():
        row.corroborated_signals.append(("TA0008", confidence, reason))

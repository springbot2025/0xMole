"""Bounded passive correlation of native Linux audit and auditd telemetry."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


AUDIT_LOG = re.compile(r"audit\.log(?:\.\d+)?$")
RFC5424 = re.compile(
    r"^<\d{1,3}>\d{1,2}\s+\S+\s+\S+\s+(auditd|audit|audispd|kernel)\s+"
    r"\S+\s+\S+\s+(?:-|(?:\[[^\]\r\n]*\])+)\s+(.+)$"
)
AUDIT_LINE = re.compile(
    r"^(?:node=([a-z0-9_.-]{1,128})\s+)?type=(syscall|path)\s+"
    r"msg=audit\((\d{9,11})(?:\.(\d{1,9}))?:(\d{1,16})\):\s*(.+)$"
)
AUDIT_FIELDS = re.compile(r'(?<!\S)([a-z][a-z0-9_]{0,39})=(?:"([^"\r\n]*)"|([^\s"]+))')
RULE_FILE = re.compile(r"/etc/audit/(?:audit\.rules|auditd\.conf|rules\.d/[a-z0-9_.-]{1,100}\.rules)$")
RELOAD_FAILURE = re.compile(
    r"^reload (?:rejected|failed): (?P<path>[/a-z0-9_.-]{1,180}) "
    r"(?:missing from input|not found|unavailable)\.?$"
)
BOOT_ID = re.compile(r"[a-f0-9]{32}$")
HEX = re.compile(r"[0-9a-f]{2,4096}$")
UNLINK_SYSCALLS = {
    "c000003e": {"87", "263"},    # x86-64
    "40000003": {"10", "301"},    # x86
    "c00000b7": {"35"},           # arm64
}
VOLATILE_ACTORS = ("/tmp/", "/var/tmp/", "/dev/shm/")
MAX_EFFECT_DELAY = 30
MAX_AUDIT_ENDPOINT_SKEW = 4
MAX_PROCESS_AGE = 120
MAX_WINDOW_MATCHES = 32
MAX_EFFECTS_PER_CHANGE = 3


@dataclass(frozen=True, slots=True)
class AuditFact:
    kind: str
    host: str
    timestamp: float
    serial: tuple[str, ...] = ()
    boot: str = ""
    path: str = ""
    pid: str = ""
    executable: str = ""


Evidence = tuple["Observation", AuditFact]


@dataclass(frozen=True, slots=True)
class Change:
    fact: AuditFact
    native_records: tuple["Observation", ...] = ()
    confident: bool = False


def _boot(value: str) -> str | None:
    if value in {"", "-"}:
        return ""
    result = value.replace("-", "")
    return result if BOOT_ID.fullmatch(result) else None


def _pathname(value: str) -> str:
    if not value.startswith("/") and len(value) % 2 == 0 and HEX.fullmatch(value):
        try:
            value = bytes.fromhex(value).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return ""
    if not value.startswith("/") or not value.isprintable() or ".." in value.split("/"):
        return ""
    return value


def _pid(value: str) -> str:
    if len(value) > 10 or not value.isascii() or not value.isdecimal():
        return ""
    pid = int(value)
    return str(pid) if 4 < pid < 2**32 else ""


def _native_fact(event: Event, message: str) -> AuditFact | None:
    match = AUDIT_LINE.fullmatch(message)
    if not match:
        return None
    node, kind, seconds, fraction, serial, body = match.groups()
    if node and node.split(".", 1)[0] != event.host:
        return None
    fields = {}
    for name, quoted, token in AUDIT_FIELDS.findall(body):
        if name in fields:
            return None
        fields[name] = quoted or token
    boot = _boot(fields.get("boot_id", "") or event.fields.get("boot_id", ""))
    if boot is None:
        return None
    fractional = (fraction or "").ljust(9, "0")
    stamp = int(seconds) + int(fractional) / 1_000_000_000
    if not 0 < stamp < 10_000_000_000:
        return None
    key = event.path, event.host, node or event.host, boot, f"{seconds}.{fractional}", serial
    if kind == "syscall":
        if (fields.get("success") != "yes" or fields.get("exit") != "0" or
                fields.get("syscall") not in UNLINK_SYSCALLS.get(fields.get("arch", ""), ())):
            return None
        pid = _pid(fields.get("pid", ""))
        executable = _pathname(fields.get("exe", ""))
        if pid and executable:
            return AuditFact("syscall", event.host, stamp, key, boot,
                             pid=pid, executable=executable)
    if kind == "path":
        path = _pathname(fields.get("name", ""))
        if fields.get("nametype") == "delete" and RULE_FILE.fullmatch(path):
            return AuditFact("path", event.host, stamp, key, boot, path)
    return None


def audit_fact(event: Event) -> AuditFact | None:
    """Extract exact source records without accepting arbitrary log messages as auditd."""
    if not event.host:
        return None
    if event.source == "ecar":
        if (event.timestamp is None or event.object_type != "file" or
                event.action not in {"delete", "remove"} or not event.image.startswith("/") or
                not event.pid or not RULE_FILE.fullmatch(event.target)):
            return None
        boot = _boot(event.fields.get("boot_id", ""))
        if boot is None:
            return None
        return AuditFact("delete", event.host, event.timestamp, boot=boot, path=event.target,
                         pid=event.pid, executable=event.image)
    if event.source not in {"text", "syslog"}:
        return None
    basename = event.path.rsplit("/", 1)[-1]
    message = event.text.strip()
    if AUDIT_LOG.fullmatch(basename):
        return _native_fact(event, message)
    if event.source == "syslog" and (frame := RFC5424.fullmatch(message)):
        program, message = frame.groups()
        if program == "auditd" and event.timestamp is not None and (effect := RELOAD_FAILURE.fullmatch(message)):
            path = effect["path"]
            if (path.startswith("/") and RULE_FILE.fullmatch(path) or "/" not in path and
                    (path.endswith(".rules") or path == "auditd.conf")):
                return AuditFact("reload-failure", event.host, event.timestamp, path=path)
        if "msg=audit(" in message:
            return _native_fact(event, message)
    return None


def _time(pair: Evidence) -> float:
    return pair[1].timestamp


def _change_time(change: Change) -> float:
    return change.fact.timestamp


def _interval(entries: list[Evidence], start: float, end: float) -> list[Evidence] | None:
    lower = bisect_left(entries, start, key=_time)
    upper = bisect_right(entries, end, lo=lower, key=_time)
    return entries[lower:upper] if upper - lower <= MAX_WINDOW_MATCHES else None


def _qualified_change(row: Observation, fact: AuditFact) -> bool:
    return fact.executable.startswith(VOLATILE_ACTORS) and any(
        tactic == "TA0112" and score >= 80 and reason == "linux-auditing-file-change"
        for tactic, score, reason in row.signals
    )


def _live_process(rows: list[Observation], wanted: set[tuple[str, str]]) -> dict:
    by_pid: dict[tuple[str, str], list[tuple[float, str, bool]]] = defaultdict(list)
    for row in rows:
        if row.source != "ecar" or row.timestamp is None or row.kind not in {"process", "process_end"}:
            continue
        for key in row.keys:
            if key[0] == "pid" and (identity := (key[1], key[2])) in wanted:
                by_pid[identity].append((row.timestamp, row.activity[0], row.kind == "process"))
    for lifetimes in by_pid.values():
        lifetimes.sort()
    return by_pid


def _observed_actor(fact: AuditFact, endpoint_stamp: float,
                    boundaries: list[tuple[float, str, bool]]) -> bool:
    early = min(fact.timestamp, endpoint_stamp)
    late = max(fact.timestamp, endpoint_stamp)
    upper = bisect_right(boundaries, early, key=lambda entry: entry[0])
    if not upper or upper != bisect_right(boundaries, late, key=lambda entry: entry[0]):
        return False
    when, image, start = boundaries[upper - 1]
    lower = bisect_left(boundaries, when, hi=upper, key=lambda entry: entry[0])
    return (upper - lower <= MAX_WINDOW_MATCHES and len(set(boundaries[lower:upper])) == 1 and
            start and image == fact.executable and late - when <= MAX_PROCESS_AGE)


def _native_changes(records: list[Evidence], endpoint: dict[tuple[str, str, str, str], list[Evidence]],
                    rows: list[Observation]) -> list[Change]:
    native: dict[tuple[str, ...], list[Evidence]] = defaultdict(list)
    for row, fact in records:
        if fact.kind in {"syscall", "path"} and len(native[fact.serial]) <= MAX_WINDOW_MATCHES:
            native[fact.serial].append((row, fact))
    if not native:
        return []
    actor_keys = {(fact.host, fact.pid) for items in native.values() for _, fact in items
                  if fact.kind == "syscall"}
    lifetimes = _live_process(rows, actor_keys)
    result = []
    for transaction in native.values():
        calls = [(row, fact) for row, fact in transaction if fact.kind == "syscall"]
        paths = [(row, fact) for row, fact in transaction if fact.kind == "path"]
        if len(transaction) > MAX_WINDOW_MATCHES or len(calls) != 1 or len(paths) != 1:
            continue
        call_row, call = calls[0]
        path_row, path = paths[0]
        boundaries = lifetimes.get((call.host, call.pid), [])
        if not _observed_actor(call, call.timestamp, boundaries):
            continue
        options = _interval(endpoint.get((call.host, call.pid, call.executable, path.path), []),
                            call.timestamp - MAX_AUDIT_ENDPOINT_SKEW,
                            call.timestamp + MAX_AUDIT_ENDPOINT_SKEW)
        if options is None or any((call.boot and change.boot and call.boot != change.boot) or
                                  not _observed_actor(call, change.timestamp, boundaries)
                                  for _, change in options):
            continue
        change = AuditFact("delete", call.host, call.timestamp, boot=call.boot, path=path.path,
                           pid=call.pid, executable=call.executable)
        result.append(Change(change, (call_row, path_row), call.executable.startswith(VOLATILE_ACTORS)))
    return result


def refine_auditing(records: list[Evidence], *, rows: list[Observation], review_context: bool = False) -> None:
    """Find proven rule removals with a separate observed security effect."""
    effects = [(row, fact) for row, fact in records if fact.kind == "reload-failure"]
    if not effects:
        return
    endpoint: dict[tuple[str, str, str, str], list[Evidence]] = defaultdict(list)
    changes = []
    for row, fact in records:
        if fact.kind != "delete":
            continue
        endpoint[fact.host, fact.pid, fact.executable, fact.path].append((row, fact))
        changes.append(Change(fact, confident=_qualified_change(row, fact)))
    for entries in endpoint.values():
        entries.sort(key=_time)
    changes.extend(_native_changes(records, endpoint, rows))

    by_file: dict[tuple[str, str], list[Change]] = defaultdict(list)
    for change in changes:
        fact = change.fact
        by_file[fact.host, fact.path.rsplit("/", 1)[-1]].append(change)
    for entries in by_file.values():
        entries.sort(key=_change_time)
    promoted = set()
    effect_counts: dict[tuple, int] = defaultdict(int)
    for row, effect in sorted(effects, key=_time):
        basename = effect.path.rsplit("/", 1)[-1]
        entries = by_file.get((effect.host, basename), [])
        lo = bisect_left(entries, effect.timestamp - MAX_EFFECT_DELAY, key=_change_time)
        hi = bisect_right(entries, effect.timestamp, lo=lo, key=_change_time)
        if not 0 < hi - lo <= MAX_WINDOW_MATCHES:
            continue
        options = [entry for entry in entries[lo:hi] if not effect.path.startswith("/") or
                   entry.fact.path == effect.path]
        owners = {(item.fact.path, item.fact.pid, item.fact.executable) for item in options}
        boots = {item.fact.boot for item in options if item.fact.boot}
        if len(owners) != 1 or len(boots) > 1:
            continue
        supported = [change for change in options if change.confident]
        if not supported:
            if review_context:
                timing = effect.timestamp - options[-1].fact.timestamp
                row.review_signals.append(("", 54, "context-audit-configuration-reload"))
                row.review_activity = (effect.path, f"Audit reload failed {timing:g}s after configuration deletion.")
            continue
        scope = (effect.host, *next(iter(owners)), supported[-1].fact.timestamp)
        if effect_counts[scope] >= MAX_EFFECTS_PER_CHANGE:
            continue
        effect_counts[scope] += 1
        row.corroborated_signals.append(("TA0112", 84, "audit-reload-lost-observed-rule"))
        for change in supported:
            for witness in change.native_records:
                if witness.ident not in promoted:
                    witness.corroborated_signals.append(("TA0112", 83, "audit-serial-confirmed-rule-removal"))
                    promoted.add(witness.ident)

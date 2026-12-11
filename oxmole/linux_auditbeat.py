"""Map native Auditbeat auditd records to endpoint fields without changing source identities."""

from __future__ import annotations

import re
import shlex
from datetime import UTC, datetime
from ipaddress import ip_address

HOSTNAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")


EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
DECIMAL = re.compile(r"[0-9]{1,12}")
HEX_ARGUMENT = re.compile(r"(?:0x)?[0-9a-f]{1,16}")
ACTION = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
SUCCESS = {"success", "successful", "yes"}
FAILURE = {"failure", "failed", "fail", "no"}
PROTECTION_SYSCALLS = {"mmap", "mmap2", "mprotect", "pkey_mprotect"}
FILE_OPEN_SYSCALLS = {"open", "openat", "openat2", "creat"}


def _value(record: dict, *parts: str):
    # Elasticsearch exports can mix dotted and nested keys. Never attribute
    # an action if two encodings of one source field disagree.
    candidates = []
    for end in range(1, len(parts) + 1):
        key = ".".join(parts[:end])
        if key not in record:
            continue
        value = record[key]
        if end < len(parts):
            if not isinstance(value, dict):
                continue
            value = _value(value, *parts[end:])
        if value is not None:
            candidates.append(value)
    if not candidates:
        return None
    if any(value != candidates[0] for value in candidates[1:]):
        raise ValueError("Conflicting representations of one audit field")
    return candidates[0]


def _text(value) -> str:
    return str(value) if type(value) in {str, int} and len(str(value)) <= 8192 else ""


def _int(value, *, maximum=2**32 - 1) -> int | None:
    token = _text(value)
    if not DECIMAL.fullmatch(token):
        return None
    result = int(token)
    return result if result <= maximum else None


def _ip(value) -> str:
    if not isinstance(value, str) or not value:
        return ""
    try:
        return str(ip_address(value))
    except ValueError:
        return ""


def _timestamp_ms(record: dict) -> int:
    stamp = _value(record, "@timestamp") or _value(record, "event", "created")
    if not isinstance(stamp, str) or not 10 <= len(stamp) <= 64:
        raise ValueError("Auditbeat event lacks an authoritative timestamp")
    parsed = datetime.fromisoformat(stamp)
    if parsed.tzinfo is None:
        raise ValueError("Unzoned audit timestamp")
    delta = parsed - EPOCH
    return delta.days * 86_400_000 + delta.seconds * 1000 + delta.microseconds // 1000


def _host(record: dict) -> str:
    host = (
        _text(_value(record, "host", "name"))
        or _text(_value(record, "host", "hostname"))
        or _text(_value(record, "host"))
        or _text(_value(record, "auditd", "node"))
    ).casefold()
    if not HOSTNAME.fullmatch(host):
        raise ValueError("Auditbeat event lacks a valid recorded hostname")
    return host


def _outcome(record: dict) -> str:
    outcome = _text(_value(record, "event", "outcome")).casefold()
    result = _text(_value(record, "auditd", "result")).casefold()
    if (outcome in SUCCESS and result in FAILURE) or (
        outcome in FAILURE and result in SUCCESS
    ):
        raise ValueError("Conflicting audit results")
    observed = outcome if outcome in SUCCESS | FAILURE else result
    if observed in SUCCESS:
        return "success"
    if observed in FAILURE:
        return "failure"
    return "unknown"


def _kind(action: str, syscall: str, outcome: str, path: str) -> tuple[str, str]:
    success = outcome == "success"
    if action in {"executed", "process-started"} or syscall in {"execve", "execveat"}:
        return "process", "create" if success else "execute_attempt"
    if action == "connected-to" or syscall == "connect":
        return "flow", "connect" if success else "connect_attempt"
    if action == "bound-socket" or syscall == "bind":
        return "flow", "bind" if success else "bind_attempt"
    if action == "started-session":
        return "user_session", "start" if success else "start_attempt"
    if action in {"deleted", "deleted-file", "removed-file"} or syscall in {
        "unlink",
        "unlinkat",
    }:
        return "file", "delete" if success and path else "delete_attempt"
    if syscall in {"ftruncate", "truncate"}:
        return "file", "truncate" if success and path else "truncate_attempt"
    if action == "renamed" or syscall in {"rename", "renameat", "renameat2"}:
        return "file", "rename" if success else "rename_attempt"
    if action == "opened-file" or syscall in FILE_OPEN_SYSCALLS:
        return "file", "open" if success else "open_attempt"
    if action == "changed-identity-of":
        return "process", "change" if success else "change_attempt"
    if action == "allocated-memory" or syscall in PROTECTION_SYSCALLS:
        operation = (
            "protect" if syscall in {"mprotect", "pkey_mprotect"} else "allocate"
        )
        return "memory", operation if success else f"{operation}_attempt"
    return "audit", next(
        (token for token in (action, syscall) if ACTION.fullmatch(token)), "observed"
    )


def _command(record: dict) -> str:
    command = _text(_value(record, "process", "command_line"))
    if command:
        return command
    argv = _value(record, "process", "args")
    if (
        isinstance(argv, list)
        and 0 < len(argv) <= 128
        and all(isinstance(arg, str) and len(arg) <= 1024 for arg in argv)
    ):
        return shlex.join(argv)
    return _text(_value(record, "process", "title"))


def _audit_path(record: dict, syscall: str) -> str:
    path = _text(_value(record, "file", "path"))
    if path:
        return path
    # PARENT names the directory, not the object touched. Rename events can
    # contain both old and new names and need separate source/destination fields.
    paths = _value(record, "auditd", "paths")
    allowed = (
        {"normal", "create"}
        if syscall in FILE_OPEN_SYSCALLS
        else {"delete"}
        if syscall in {"unlink", "unlinkat"}
        else set()
    )
    if isinstance(paths, list) and len(paths) <= 128:
        observed = {
            _text(row.get("name"))
            for row in paths
            if isinstance(row, dict)
            and _text(row.get("nametype")).casefold() in allowed
            and _text(row.get("name")).startswith("/")
        }
        if len(observed) == 1:
            return observed.pop()
    return ""


def _audit_argument(record: dict, argument: str) -> int | None:
    value = _text(_value(record, "auditd", "data", argument)).casefold()
    return int(value, 16) if HEX_ARGUMENT.fullmatch(value) else None


def _access_mode(record: dict, syscall: str) -> str:
    if syscall == "creat":
        return "write-only"
    if syscall not in {"open", "openat"}:
        return ""
    flags = _audit_argument(record, "a2" if syscall == "openat" else "a1")
    if (
        flags is None or flags & 0x200000
    ):  # O_PATH opens a reference without read/write access.
        return ""
    return {0: "read-only", 1: "write-only", 2: "read-write"}.get(flags & 3, "")


def _protection(record: dict, syscall: str) -> str:
    if syscall not in PROTECTION_SYSCALLS:
        return ""
    flags = _audit_argument(record, "a2")
    if flags is None:
        return ""
    return (
        "".join(letter for bit, letter in ((1, "r"), (2, "w"), (4, "x")) if flags & bit)
        or "none"
    )


def _endpoint(record: dict, role: str) -> tuple[str, int | None]:
    address = _ip(_value(record, role, "ip")) or _ip(_value(record, role, "address"))
    return address, _int(_value(record, role, "port"), maximum=65535)


def _from_audit(record: dict) -> dict:
    """Return one observably equivalent event, without deriving attack labels."""
    host = _host(record)
    syscall = _text(_value(record, "auditd", "data", "syscall")).casefold()
    action = _text(_value(record, "event", "action")).casefold()
    outcome = _outcome(record)
    file_path = _audit_path(record, syscall)
    kind, operation = _kind(action, syscall, outcome, file_path)
    src_ip, src_port = _endpoint(record, "source")
    dst_ip, dst_port = _endpoint(record, "destination")
    parent = _int(
        _value(record, "process", "parent", "pid")
        or _value(record, "process", "ppid")
        or _value(record, "auditd", "data", "ppid")
    )
    pid = _int(
        _value(record, "process", "pid") or _value(record, "auditd", "data", "pid")
    )
    principal = (
        _text(_value(record, "user", "name"))
        or _text(_value(record, "user", "id"))
        or _text(_value(record, "auditd", "data", "uid"))
    )
    direction = _text(_value(record, "network", "direction")).casefold()
    direction = {"ingress": "inbound", "egress": "outbound"}.get(direction, direction)
    properties = {
        "command_line": _command(record),
        "image_path": _text(_value(record, "process", "executable"))
        or _text(_value(record, "auditd", "data", "exe")),
        "parent_image_path": _text(_value(record, "process", "parent", "executable")),
        "cwd": _text(_value(record, "process", "working_directory"))
        or _text(_value(record, "auditd", "data", "cwd")),
        "file_path": file_path,
        "file_access_mode": _access_mode(record, syscall),
        "memory_protection": _protection(record, syscall),
        "audit_serial": _text(_value(record, "auditd", "sequence")),
        "audit_arch": _text(_value(record, "auditd", "data", "arch")),
        "audit_exit": _text(_value(record, "auditd", "data", "exit")),
        "syscall": syscall,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": _text(_value(record, "network", "transport")),
        "direction": direction if direction in {"inbound", "outbound"} else "",
        "session_id": _text(_value(record, "auditd", "session")),
        "tty": _text(_value(record, "auditd", "data", "tty")),
        "effective_user_id": _text(_value(record, "user", "effective", "id")),
        "result": _text(_value(record, "auditd", "result")),
        "outcome": outcome,
    }
    top = {
        "timestamp_ms": _timestamp_ms(record),
        "hostname": host,
        "object": kind,
        "action": operation,
        "pid": pid,
        "ppid": parent,
        "principal": principal,
        "boot_id": _text(_value(record, "host", "boot_id")),
        "_source_path": record.get("_source_path", ""),
    }
    return {
        **{key: value for key, value in top.items() if value not in ("", None)},
        "properties": {
            key: value for key, value in properties.items() if value not in ("", None)
        },
    }


def auditbeat_ecar(record: dict) -> dict | None:
    """Return a fresh normalized record only for an identified native auditd event."""
    if (
        "@timestamp" not in record
        or "object" in record
        or not any(
            key in record
            for key in ("auditd", "auditd.sequence", "auditd.data.syscall")
        )
    ):
        return None
    try:
        if (
            _value(record, "event", "module") != "auditd"
            or _int(_value(record, "auditd", "sequence"), maximum=2**63 - 1) is None
        ):
            return None
        if not isinstance(
            _value(record, "auditd", "data", "syscall"), str
        ) and not _value(record, "event", "action"):
            return None
        return _from_audit(record)
    except (ValueError, OverflowError, RecursionError):
        return None

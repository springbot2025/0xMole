"""Bounded, tactic-neutral review of an explicit operand followed by a real file change."""

from collections import defaultdict
from dataclasses import dataclass
import re
from typing import NamedTuple


TTY = re.compile(r"(?:pts/?[0-9]{1,6}|tty[0-9]{1,6})")
REGULAR = re.compile(r"010[0-7]{4}")
SYMLINK = re.compile(r"012[0-7]{4}")
OPTION = re.compile(r"--?[A-Za-z][A-Za-z0-9_-]{0,36}")
MAX_PROCESSES, PER_SOURCE, PER_PROCESS = 1024, 256, 48
MAX_GROUPS, GROUPS_PER_SOURCE = 12, 4
WINDOW_NS = 30_000_000_000
CREATED_FILE = "created a regular file at the named path"
REPLACED_FILE = "renamed a file into the named path"
CREATED_LINK = "created a symbolic link"


class ReviewPath(NamedTuple):
    name: str
    role: str
    mode: str


@dataclass(slots=True)
class Fact:
    key: tuple
    time_ns: int
    serial: int
    identity: tuple
    operation: str
    operands: tuple
    parts: tuple
    detail: str


def _path(value, cwd):
    if not isinstance(value, str) or not value or len(value) > 1024 or not value.isprintable():
        return ""
    if value.startswith("./"):
        value = value[2:]
    absolute = value.startswith("/")
    if not absolute and (not cwd or value.startswith("-")):
        return ""
    parts = (value[1:] if absolute else value).split("/")
    if any(p in {"", ".", ".."} for p in parts):
        return ""
    return value if absolute else cwd.rstrip("/") + "/" + value


def _mutation(call, role, mode):
    if call in {"symlink", "symlink-dirfd"} and role == "CREATE" and SYMLINK.fullmatch(mode):
        return CREATED_LINK
    if not REGULAR.fullmatch(mode):
        return ""
    if role == "CREATE":
        if call in {"rename", "rename-dirfd"}:
            return REPLACED_FILE
        if call in {"open", "openat", "openat-cwd", "creat"}:
            return CREATED_FILE
    if role == "DELETE":
        if call in {"unlink", "unlinkat", "unlinkat-dirfd"}:
            return "removed the named directory entry"
        if call in {"rename", "rename-dirfd"}:
            return "renamed the original directory entry"
    if call == "enable-exec" and role == "NORMAL" and not int(mode, 8) & 0o111:
        return "set executable permission on a previously non-executable regular file"
    return ""


class AuditOperationReview:
    def __init__(self):
        self.processes = {}
        self.source_counts = defaultdict(int)
        self.keys = set()

    def record(self, key, sysrow, roles):
        call, image, pid, ppid, auid, ses, tty, result, euid = sysrow.data
        if (not TTY.fullmatch(tty) or not re.fullmatch(r"[0-9]{1,10}", euid) or
                int(pid) < 2 or int(ppid) < 1 or result.startswith("-")):
            return
        slot = (*key[:4], pid)
        process = self.processes.get(slot, ())
        if process is None:
            return
        if not process and (len(self.processes) >= MAX_PROCESSES or self.source_counts[key[:4]] >= PER_SOURCE):
            return
        cwd_parts = roles.get("CWD", ())
        cwd = cwd_parts[0].data if len(cwd_parts) == 1 and isinstance(cwd_parts[0].data, str) else ""
        if call == "exec":
            args = roles.get("EXECVE", ())
            argv = args[0].data if len(args) == 1 and args[0].data else ()
            tokens = argv[1:]
            # Every observed exec is a PID-reuse boundary, even if its argv is missing.
            paths = tuple(dict.fromkeys(p for arg in tokens if (p := _path(arg, cwd))))
            parts = (sysrow, *args[:1], *(cwd_parts if paths and any(not a.startswith("/") for a in tokens) else ()))
            options = " ".join(a for a in tokens if OPTION.fullmatch(a))[:90]
            detail = image + (" " + options if options else "")
            operation = "exec"
        else:
            if call not in {"open", "openat", "openat-cwd", "creat", "unlink", "unlinkat", "unlinkat-dirfd",
                            "rename", "rename-dirfd", "enable-exec", "symlink", "symlink-dirfd"}:
                return
            # Without AT_FDCWD a relative path cannot be resolved from CWD. For chmod and
            # unlinkat the shared syscall parser intentionally doesn't expose the directory FD.
            relative = call in {"open", "openat-cwd", "creat", "rename", "unlink", "symlink"}
            changes = []
            for row in (*roles.get("PATH", ()), *roles.get("REVIEW_PATH", ())):
                if not row.data:
                    continue
                name, role, mode = row.data[:3]
                action = _mutation(call, role, mode)
                path = _path(name, cwd if relative else "") if action else ""
                if path:
                    changes.append((path, action, row))
            if not changes:
                return
            paths = tuple(c[0] for c in changes)
            parts = (sysrow, tuple(changes), *(cwd_parts if any(not c[2].data[0].startswith("/") for c in changes) else ()))
            operation, detail = "effect", ""
        if not process:
            self.source_counts[key[:4]] += 1
            process = self.processes[slot] = []
        if len(process) >= PER_PROCESS:
            self.keys.difference_update(f.key for f in process)
            self.processes[slot] = None
            return
        self.keys.add(key)
        t = int(key[4]) * 1_000_000_000 + int(key[5])
        process.append(Fact(key, t, int(key[-1]), (image, ppid, auid, ses, tty, euid), operation, paths, parts, detail))

    def apply(self, rows, conflicts):
        from .detection import Observation

        existing = {r.ident: r for r in rows}
        claimed_events = {r.audit_event for r in rows if r.audit_event and
                          (r.review_group or r.signals or r.review_signals or r.corroborated_signals)}
        groups, seen, count = defaultdict(int), set(), 0
        for facts in self.processes.values():
            if not facts:
                continue
            cmd = None
            for f in sorted(facts, key=lambda a: (a.time_ns, a.serial)):
                if f.operation == "exec":
                    cmd = f if f.key not in conflicts and f.key not in claimed_events else None
                    continue
                if (cmd is None or not cmd.operands or cmd.identity != f.identity or f.key in conflicts or
                        f.key in claimed_events or f.time_ns - cmd.time_ns > WINDOW_NS or f.serial <= cmd.serial):
                    continue
                matches = [change for change in f.parts[1] if change[0] in cmd.operands]
                if len(matches) == 2 and any(c[1] == "renamed the original directory entry" for c in matches):
                    matches = [c for c in matches if c[1] == "renamed a file into the named path"]
                if len(matches) != 1:
                    continue
                path, operation, primary_part = matches[0]
                image = f.identity[0]
                signature = (*f.key[:4], image, path, operation)
                if signature in seen or groups[f.key[:4]] >= GROUPS_PER_SOURCE:
                    continue
                event_parts = ((f, primary_part), (cmd, cmd.parts[1]), (cmd, cmd.parts[0]), (f, f.parts[0]),
                               *((cmd, p) for p in cmd.parts[2:]), *((f, p) for p in f.parts[2:]))
                ids = [part.ident for _, part in event_parts]
                if (len(set(ids)) != len(ids) or any(i in existing and (existing[i].review_group or
                        existing[i].signals or existing[i].review_signals or existing[i].corroborated_signals) for i in ids)):
                    continue
                group = ("audit-operation-review", f.key[1], primary_part.ident)
                for event, part in event_parts:
                    if part.ident not in existing:
                        new = Observation(part.ident, event.time_ns / 1e9, "text", event.key[1].split(".", 1)[0], "audit",
                                          (image, path), (), (), [], host_identity=event.key[1], review_only=True)
                        rows.append(new)
                        existing[part.ident] = new
                    row = existing[part.ident]
                    row.audit_event = event.key
                    row.review_group = group
                    if part is primary_part:
                        row.operation = operation
                        row.review_role = "audit-operation-review"
                        row.review_signals.append(("", 60, "audit-operation-review"))
                        row.review_activity = (image, path)
                        row.review_note = "The named process " + operation + ". The independent exec named this exact operand. Intent is unclassified."
                        row.witnesses = tuple(ids[1:])
                    else:
                        if event is cmd and part.kind == "EXECVE":
                            row.operation = "execve"
                        row.review_role = "audit-operation-source"
                        row.review_activity = (cmd.detail if event is cmd else image, path)
                        row.review_note = part.kind + " record in the " + ("operand's exec" if event is cmd else "file change") + " transaction."
                seen.add(signature)
                claimed_events.update((cmd.key, f.key))
                groups[f.key[:4]] += 1
                count += 1
                cmd = None
                if count >= MAX_GROUPS:
                    return

"""Confirm an interactive boot-script preparation, manager launch, and opaque child on the same inode."""

from collections import defaultdict
from dataclasses import dataclass
import re

from .linux_service_execution import SHELL, PYTHON, _same_python, opaque_execution


COMPAT_SCRIPT = re.compile(r"/etc/init\.d/([A-Za-z0-9_][A-Za-z0-9_.@-]{0,100})")
MANAGER = {"/bin/systemctl", "/usr/bin/systemctl"}
UNSET = {"4294967295", "-1", "unset"}
TTY = re.compile(r"(?:pts/?[0-9]{1,6}|tty[0-9]{1,6})")
KERNEL = re.compile(
    r"^(?:node=([A-Za-z0-9_.-]{1,253})\s+)?type=(SERVICE_START|SERVICE_STOP|SYSTEM_BOOT|SYSTEM_SHUTDOWN)\s+msg=audit\((\d{9,11})\.(\d{1,9}):(\d{1,16})\):\s+(.+)$"
)
CAUSE = "managed-boot-script-inode-executed-opaque-child"


def script_unit(path):
    if path in {"/etc/rc.local", "/etc/rc.d/rc.local"}:
        return "rc-local"
    match = COMPAT_SCRIPT.fullmatch(path)
    return match[1] if match else ""


@dataclass(frozen=True, slots=True)
class Witness:
    key: tuple
    role: str
    unit: str
    parts: tuple
    pid: str = ""
    actor: tuple = ()
    obj: tuple = ()

    @property
    def clock(self):
        return (int(self.key[4]) * 1_000_000_000 + int(self.key[5]), int(self.key[-1]))


def previous(first, last, seconds):
    a, ai = first.clock
    b, bi = last.clock
    return ai < bi and 0 <= b - a <= seconds * 1_000_000_000


class BootScriptExecution:
    def __init__(self):
        self.scopes = defaultdict(list)
        self.keys = set()
        self.closed = set()
        self.boundaries = defaultdict(list)

    def _add(self, fact):
        scope = fact.key[:4]
        if scope in self.closed or (scope not in self.scopes and len(self.scopes) >= 64):
            return
        group = self.scopes[scope]
        if len(group) >= 2048:
            self.closed.add(scope)
            group.clear()
            return
        self.keys.add(fact.key)
        group.append(fact)

    def state(self, ident, event, record):
        raw = record.get("raw_text")
        if not isinstance(raw, str) or not any(
            t in raw for t in ("type=SERVICE_", "type=SYSTEM_BOOT ", "type=SYSTEM_SHUTDOWN ")
        ):
            return
        from .native_linux_audit import _native_audit_header
        from .linux_audit_fragments import _service_state

        header = _native_audit_header(event, record, KERNEL)
        if header is None:
            return
        key, kind, body = header
        if kind in {"SYSTEM_BOOT", "SYSTEM_SHUTDOWN"}:
            scope = key[:4]
            if len(self.boundaries[scope]) < 64:
                self.boundaries[scope].append(Witness(key, "boundary", "", ()))
            else:
                self.closed.add(scope)
            return
        unit, outcome = _service_state(body)
        if unit:
            self._add(
                Witness(
                    key,
                    "ack" if kind == "SERVICE_START" and outcome == "success" else "state",
                    unit,
                    ((ident, "state"),),
                )
            )

    def record(self, key, sys, roles):
        call, image, pid, ppid, auid, session, tty, exitcode, euid = sys.data
        if euid != "0" or call not in {
            "enable-exec",
            "exec",
            "creat",
            "rename",
            "open",
            "openat",
            "openat-cwd",
        }:
            return
        actor = (auid, session, tty)
        terminal = (
            auid.isdecimal()
            and int(auid) < 4294967295
            and session.isdecimal()
            and int(session) < 4294967295
            and TTY.fullmatch(tty)
        )
        paths = []
        for p in roles.get("PATH", ()):
            if not p.data or len(p.data) != 4:
                continue
            path, nature, mode, inode = p.data
            if script_unit(path) and inode and re.fullmatch(r"010[0-7]{4}", mode):
                paths.append((p, path, nature, inode))
        args = roles.get("EXECVE", ())
        words = args[0].data if len(args) == 1 and args[0].data else ()
        if terminal:
            if (
                call == "exec"
                and image in MANAGER
                and len(words) == 3
                and words[0].rsplit("/", 1)[-1] == "systemctl"
                and words[1] == "start"
            ):
                unit = words[2].removesuffix(".service")
                if re.fullmatch(r"[\w@.-]{1,100}", unit):
                    self._add(
                        Witness(key, "request", unit, ((args[0].ident, "arguments"),), pid, actor)
                    )
                return
            if len(paths) != 1:
                return
            obj, path, nature, inode = paths[0]
            is_effect = (
                call == "enable-exec"
                and image in {"/bin/chmod", "/usr/bin/chmod"}
                and nature == "NORMAL"
                or call in {"creat", "rename", "open", "openat", "openat-cwd"}
                and nature == "CREATE"
            )
            if is_effect:
                self._add(
                    Witness(
                        key,
                        "prepare",
                        script_unit(path),
                        ((sys.ident, "syscall"), (obj.ident, "path")),
                        pid,
                        actor,
                        (path, inode),
                    )
                )
        elif (
            call == "exec"
            and words
            and auid in UNSET
            and session in UNSET
            and tty in {"?", "(none)", "-"}
            and exitcode == "0"
        ):
            if (
                image in SHELL
                and ppid == "1"
                and len(words) == 3
                and words[0].rsplit("/", 1)[-1] in {"sh", "bash", "dash"}
                and words[2] == "start"
            ):
                chosen = [x for x in paths if x[1] == words[1] and x[2] == "NORMAL"]
                if len(chosen) == 1:
                    p, path, _, inode = chosen[0]
                    self._add(
                        Witness(
                            key,
                            "manager-script",
                            script_unit(path),
                            ((sys.ident, "syscall"), (args[0].ident, "arguments"), (p.ident, "path")),
                            pid,
                            (),
                            (path, inode),
                        )
                    )
            elif (
                PYTHON.fullmatch(image)
                and len(words) == 3
                and _same_python(image, words[0])
                and words[1] == "-c"
                and opaque_execution(words[2])
            ):
                self._add(
                    Witness(
                        key,
                        "opaque-child",
                        "",
                        ((sys.ident, "syscall"), (args[0].ident, "arguments")),
                        pid,
                    )
                )

    def chains(self, process_scopes, conflicts):
        for scope, group in self.scopes.items():
            if scope in self.closed:
                continue
            table = process_scopes.get(scope)
            if not table:
                continue
            table.prepare()
            known = {}
            repeated = set()
            for f in group:
                if f.key in known:
                    repeated.add(f.key)
                known[f.key] = f
            for key in repeated | conflicts | table.conflicts:
                known.pop(key, None)
            outcomes = defaultdict(list)
            for f in known.values():
                outcomes[f.role, f.unit].append(f)
            for child in outcomes["opaque-child", ""]:
                proc = table.by_key.get(child.key)
                if not proc or proc.euid != "0" or proc.uid != "0":
                    continue
                parent, _ = table.parent(proc)
                script = known.get(parent.key) if parent else None
                if (
                    not script
                    or script.role != "manager-script"
                    or parent.uid != "0"
                    or not previous(script, child, 3)
                ):
                    continue
                starts = [r for r in outcomes["request", script.unit] if previous(r, script, 5)]
                ack = [r for r in outcomes["ack", script.unit] if previous(child, r, 5)]
                if len(starts) != 1 or len(ack) != 1:
                    continue
                request = starts[0]
                end = ack[0]
                prep = [
                    r
                    for r in outcomes["prepare", script.unit]
                    if r.obj == script.obj and r.actor == request.actor and previous(r, request, 900)
                ]
                if not prep:
                    continue
                prep.sort(key=lambda f: f.clock)
                first = prep[-1]
                # Mark just the last observed operation on the actual launched inode.
                if any(
                    first.clock[0] <= b.clock[0] <= end.clock[0] for b in self.boundaries[scope]
                ) or any(
                    previous(request, f, 12) and previous(f, end, 12)
                    for f in outcomes["state", script.unit]
                ):
                    continue
                yield (first, request, script, child, end)

    def apply(self, rows, process_scopes, conflicts):
        from .detection import Observation

        index = {r.ident: r for r in rows}
        for chain in self.chains(process_scopes, conflicts):
            for f in chain:
                for ident, part in f.parts:
                    if ident not in index:
                        host = f.key[1]
                        r = Observation(
                            ident,
                            f.clock[0] / 1e9,
                            "text",
                            host.split(".")[0],
                            "audit",
                            ("systemd boot script", f.role),
                            (),
                            (),
                            [],
                            host_identity=host,
                            operation=f.role,
                            audit_event=f.key,
                        )
                        rows.append(r)
                        index[ident] = r
                    r = index[ident]
                    r.review_only = False
                    tactic = (
                        "TA0003"
                        if f.role == "ack" or f.role == "manager-script" and part == "path"
                        else "TA0002" if f.role == "opaque-child" and part == "arguments" else ""
                    )
                    signal = (tactic, 89 if tactic else 81, CAUSE)
                    if signal not in r.corroborated_signals:
                        r.corroborated_signals.append(signal)

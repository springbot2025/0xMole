"""Recognize a service identity opening a terminal and running a multi-purpose host inventory."""
import ast
from collections import defaultdict
from dataclasses import dataclass
import re

from .linux_service_execution import PYTHON, SHELL, _same_python


SIMPLE = {"whoami": "identity", "id": "identity", "groups": "identity", "hostname": "host",
          "uname": "host", "lspci": "hardware", "lsusb": "hardware", "systemd-detect-virt": "virtualization",
          "aa-status": "security-controls", "getenforce": "security-controls"}
PROGRAMS = set(SIMPLE) | {"crontab", "ps", "capsh", "sudo"}
SCRIPT = re.compile(r"(?:\./|/(?:tmp|var/tmp|dev/shm)/)(?:[\w@.+-]+/){0,6}[\w@.+-]{1,100}", re.ASCII)


def _pty_target(source):
    if len(source) > 300 or "pty" not in source or "spawn" not in source:
        return ""
    try:
        body = ast.parse(source.strip()).body
    except (SyntaxError, ValueError):
        return ""
    if len(body) != 2 or not isinstance(body[1], ast.Expr):
        return ""
    module, call = body[0], body[1].value
    if not isinstance(call, ast.Call) or len(call.args) != 1 or call.keywords:
        return ""
    if isinstance(module, ast.Import) and len(module.names) == 1 and module.names[0].name == "pty":
        name = module.names[0].asname or "pty"
        valid = isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and (
            call.func.value.id == name and call.func.attr == "spawn")
    elif (isinstance(module, ast.ImportFrom) and module.module == "pty" and not module.level
          and len(module.names) == 1 and module.names[0].name == "spawn"):
        valid = isinstance(call.func, ast.Name) and call.func.id == (module.names[0].asname or "spawn")
    else:
        return ""
    arg = call.args[0]
    return arg.value if valid and isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value in SHELL else ""


def _inventory(program, args):
    if not args:
        return SIMPLE.get(program, "")
    if program == "uname" and args in {("-a",), ("-r",)}:
        return "host"
    if program == "ps" and (args in {("aux",), ("ax",), ("-ef",)} or
            len(args) == 2 and args[0] == "-eo" and re.fullmatch(r"[a-zA-Z,_]{2,100}", args[1])):
        return "process-list"
    if program == "crontab" and args == ("-l",):
        return "scheduled-jobs"
    if program == "capsh" and args == ("--print",) or program == "sudo" and args in {("-l",), ("-n", "-l")}:
        return "privileges"
    return ""


@dataclass(frozen=True, slots=True)
class Request:
    key: tuple
    ident: str
    role: str
    target: str


class TerminalDiscovery:
    def __init__(self):
        self.by_scope = {}
        self.keys = set()

    def record(self, key, sys, parts):
        call, image, _, _, auid, session, tty, _, euid = sys.data
        if (call != "exec" or auid != session or auid != "4294967295" or not euid.isdecimal()
                or not 0 < int(euid) < 65534 or len(parts["EXECVE"]) != 1 or not parts["EXECVE"][0].data):
            return
        argv = parts["EXECVE"][0]
        words, program = argv.data, image.rsplit("/", 1)[-1]
        role, target = "", ""
        if tty in {"(none)", "?"} and len(words) == 3 and words[1] == "-c":
            if PYTHON.fullmatch(image) and _same_python(image, words[0]):
                target = _pty_target(words[2])
                role = "pty"
        elif re.fullmatch(r"(?:/dev/)?pts/?\d{1,5}", tty):
            if image in SHELL and words[0].rsplit("/", 1)[-1] in {"sh", program}:
                if words[1:] in {(), ("-i",)}:
                    role, target = "shell", words[0] if words[0] in SHELL else image
                elif len(words) >= 2 and SCRIPT.fullmatch(words[1]) and ".." not in words[1].split("/"):
                    role, target = "script", "local script"
            elif (image in {"/bin/" + program, "/usr/bin/" + program, "/sbin/" + program, "/usr/sbin/" + program}
                  and program in PROGRAMS and words[0].rsplit("/", 1)[-1] == program):
                role, target = "inventory", _inventory(program, words[1:])
        if not target:
            return
        scope = key[:4]
        if scope not in self.by_scope:
            if len(self.by_scope) >= 64:
                return
            self.by_scope[scope] = []
        facts = self.by_scope[scope]
        if facts is None:
            return
        if len(facts) >= 4096 or len(self.keys) >= 16384:
            self.keys.difference_update(f.key for f in facts)
            self.by_scope[scope] = None
            return
        facts.append(Request(key, argv.ident, role, target))
        self.keys.add(key)

    def apply(self, rows, scopes, conflicts, web_executions):
        from .detection import Observation
        if not web_executions:
            return
        index = {r.ident: r for r in rows}
        for scope, facts in self.by_scope.items():
            entries = web_executions.get(scope)
            table = scopes.get(scope)
            if not entries or not table or not facts:
                continue
            table.prepare()
            by_parent = defaultdict(list)
            launchers = defaultdict(list)
            for fact in facts:
                p = table.by_key.get(fact.key)
                if (fact.key in conflicts or fact.key in table.conflicts or not p or p.kind != "exec"
                        or not p.unassigned_login or p.uid != p.euid):
                    continue
                by_parent[fact.role, p.ppid].append((fact, p))
                if fact.role == "pty":
                    origins = [k for k, ts in entries.items() if k[0] == p.uid and 0 <= p.stamp - ts <= 180]
                    if len(origins) == 1:
                        launchers[origins[0]].append((fact, p))

            def children(role, parent, seconds, terminal=None):
                return [(f, p) for f, p in by_parent.get((role, parent.pid), ())
                        if p.uid == parent.uid and 0 <= p.stamp - parent.stamp <= seconds
                        and (terminal is None or terminal == p.login[2]) and table.parent(p)[0] == parent]

            for candidates in launchers.values():
                if len(candidates) != 1:
                    continue
                launcher, py = candidates[0]
                shells = [(f, p) for f, p in children("shell", py, 4) if f.target == launcher.target]
                if len(shells) != 1:
                    continue
                shell, terminal = shells[0]
                for script, interpreter in children("script", terminal, 180, terminal.login[2]):
                    commands = children("inventory", interpreter, 90, terminal.login[2])
                    families = {f.target for f, p in commands}
                    if len(families) < 3 or not families & {"security-controls", "privileges", "virtualization"}:
                        continue
                    evidence = [(launcher, py, "TA0002"), (shell, terminal, "TA0002"),
                                (script, interpreter, "TA0007"), *((f, p, "TA0007") for f, p in commands)]
                    for fact, proc, tactic in evidence:
                        for ident in (fact.ident, proc.ident):
                            if ident not in index:
                                index[ident] = Observation(ident, proc.stamp, "text", scope[1].split(".")[0], "audit",
                                    (proc.image, fact.target), (), (), [], host_identity=scope[1],
                                    audit_event=proc.key, operation=fact.role)
                                rows.append(index[ident])
                            row = index[ident]
                            signal = (tactic, 88, "service-terminal-with-multi-domain-discovery")
                            if signal not in row.corroborated_signals:
                                row.corroborated_signals.append(signal)
                            row.review_activity = (proc.image, fact.target)
                            row.review_only = False

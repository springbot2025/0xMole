"""Corroborate an interactive sudo authorization with the program the endpoint actually launched."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import PurePosixPath

# ISO collectors sometimes prepend reception time to an RFC3164 event. Use the
# emitter's name and the already normalized collector timestamp, never today's year.
AUTH = re.compile(
    r"^(?:<\d{1,3}>1 )?\d{4}-\d\d-\d\d[Tt]\S+\s+"
    r"(?:[A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+)?"
    r"([\w.-]+)\s+sudo(?:\[\d+\])?:\s+([\w.@-]+)\s+:\s+TTY=(pts/\d+|tty\d+)\s+;"
    r"\s+PWD=(/[^;\s]*)\s+;\s+USER=(?:root|#0)\s+;\s+COMMAND=(.+)$"
)
BINARY = re.compile(r"/(?:usr/)?(?:s?bin)/(touch|ls|uname|ip|cat)$")
TOKEN = re.compile(r"[a-zA-Z0-9_./:+-]{1,240}")
STAMP = re.compile(r"\d{12}(?:\.\d{2})?$")


@dataclass(frozen=True, slots=True)
class SudoFact:
    sensor: str
    machine: str
    cwd: str
    role: str
    family: str
    executable: str
    arguments: tuple
    user: str = ""
    tty: str = ""


def _path(value):
    return (
        isinstance(value, str)
        and value.startswith("/")
        and TOKEN.fullmatch(value) is not None
        and "//" not in value
        and not {"..", "."}.intersection(value.split("/"))
    )


def _protected_target(path):
    # Privileged, machine-wide targets only. Build outputs, work trees, temporary
    # staging areas and users' homes commonly receive deliberately old mtimes.
    parts = PurePosixPath(path).parts
    return len(parts) == 2 or path.startswith(
        (
            "/etc/",
            "/bin/",
            "/sbin/",
            "/lib/",
            "/usr/bin/",
            "/usr/sbin/",
            "/usr/lib/",
            "/var/log/",
        )
    )


def _analyze(args, tool, timestamp):
    if (
        tool == "touch"
        and len(args) == 4
        and args[:2] == ("-m", "-t")
        and STAMP.fullmatch(args[2])
    ):
        if not _path(args[3]) or len(args[3]) <= 1:
            return ""
        try:
            when = datetime.strptime(
                args[2], "%Y%m%d%H%M.%S" if "." in args[2] else "%Y%m%d%H%M"
            )
        except ValueError:
            return ""
        # A calendar error, ordinary preservation (-r), or a moderate skew
        # cannot establish an extreme backdate.
        if (
            when.year < 1970
            or datetime.fromtimestamp(timestamp, UTC).year - when.year < 20
        ):
            return ""
        return "backdate"
    if (
        tool == "ls"
        and len(args) == 2
        and re.fullmatch(r"-[lah]{1,3}", args[0])
        and "l" in args[0]
        and _path(args[1])
    ):
        return "inspect-time"
    if tool == "uname" and args in {("-a",), ("-r",), ("-sr",)}:
        return "kernel"
    if tool == "cat" and args == ("/proc/version",):
        return "kernel"
    if (
        tool == "cat"
        and 0 < len(args) <= 3
        and set(args) <= {"/etc/os-release", "/etc/lsb-release", "/usr/lib/os-release"}
    ):
        return "distribution"
    if tool == "ip" and args in {
        ("a",),
        ("addr",),
        ("address",),
        ("addr", "show"),
        ("address", "show"),
    }:
        return "interfaces"
    return ""


def sudo_operation_fact(event, record, review_context=False):
    if event.source not in {"ecar", "syslog"} or event.timestamp is None:
        return None
    user = tty = ""
    parts = event.path.split("/")
    if len(parts) < 3 or parts[0] != "data":
        return None
    if event.source == "syslog":
        raw = record.get("raw_text")
        if (
            not isinstance(raw, str)
            or "COMMAND=" not in raw
            or len(raw) > 2300
            or not (m := AUTH.fullmatch(raw.rstrip()))
        ):
            return None
        machine, user, tty, cwd, command = m.groups()
        argv = command.split()
        image = argv[0] if argv else ""
        role = "grant"
    else:
        if (
            event.object_type != "process"
            or event.action not in {"create", "start"}
            or event.user not in {"0", "root"}
            or not event.pid
            or event.fields.get("outcome") in {"failed", "failure"}
            or event.fields.get("result") in {"failed", "failure"}
        ):
            return None
        prop = record.get("properties")
        if not isinstance(prop, dict):
            return None
        image = prop.get("image_path", "")
        if not isinstance(image, str) or not BINARY.fullmatch(image):
            return None
        command = prop.get("command_line", "")
        if not isinstance(command, str) or len(command) > 1200 or not command:
            return None
        argv = command.split()
        if not argv or argv[0] not in {
            image,
            PurePosixPath(image).name,
            "/bin/" + PurePosixPath(image).name,
            "/sbin/" + PurePosixPath(image).name,
        }:
            return None
        machine = event.fields.get("hostname") or event.host
        cwd = prop.get("cwd", "")
        role = "exec"
    if (
        not isinstance(cwd, str)
        or not _path(cwd)
        or not machine
        or len(argv) > 8
        or not (binary := BINARY.fullmatch(image))
    ):
        return None
    if not all(TOKEN.fullmatch(a) for a in argv):
        return None
    args = tuple(argv[1:])
    family = _analyze(args, binary[1], event.timestamp)
    if not family or not review_context and family not in {"backdate", "inspect-time"}:
        return None
    return SudoFact(
        parts[1], machine.casefold(), cwd, role, family, binary[1], args, user, tty
    )


def _pairs(entries):
    grants = defaultdict(list)
    execs = defaultdict(list)
    identities = defaultdict(lambda: defaultdict(set))
    for row, f in sorted(entries, key=lambda pair: (pair[0].timestamp, pair[0].ident)):
        identities[f.sensor][f.role].add(f.machine)
        scope = f.sensor, f.cwd, f.executable, f.arguments
        (grants if f.role == "grant" else execs)[scope].append((row, f))
    matched = []
    for scope, requests in grants.items():
        actual = execs.get(scope, [])
        if not actual:
            continue
        times = [r.timestamp for r, _ in actual]
        rt = [r.timestamp for r, _ in requests]
        for grant, f in requests:
            lo = bisect_left(times, grant.timestamp - 3)
            hi = bisect_right(times, grant.timestamp + 3)
            if hi - lo != 1:
                continue
            child, process = actual[lo]
            if (
                bisect_right(rt, child.timestamp + 3)
                - bisect_left(rt, child.timestamp - 3)
                != 1
            ):
                continue
            if f.machine != process.machine and (
                process.machine != f.sensor
                or f.cwd != "/home/" + f.user
                or len(identities[f.sensor]["grant"]) != 1
                or len(identities[f.sensor]["exec"]) != 1
            ):
                continue
            matched.append((grant, child, f))
    return matched


def _candidate(anchor, peers, tactic, priority, role, summary, context):
    if not context or anchor.review_group or not peers:
        return
    anchor.review_group = ("sudo-audit", anchor.host, anchor.ident)
    anchor.review_signals.append((tactic, priority, role))
    anchor.review_role = role
    anchor.review_note = summary
    anchor.review_activity = ("interactive privileged command", summary)
    anchor.witnesses = tuple(p.ident for p in peers)
    for row in peers:
        if not row.review_group:
            row.review_group = anchor.review_group
            row.review_role = "corroborating-operation"
            row.review_note = "Separate authorization, process, or same-target follow-up recorded in this episode."
            row.review_activity = ("privileged operation", row.review_note)


def refine_sudo_operations(records, review_context=False):
    groups = defaultdict(list)
    for grant, child, f in _pairs(records):
        groups[f.sensor, f.machine, f.user, f.tty, f.cwd].append((grant, child, f))
    for operations in groups.values():
        operations.sort(key=lambda pair: pair[0].timestamp)
        times = [grant.timestamp for grant, _, _ in operations]
        for i, (grant, child, f) in enumerate(operations):
            if f.family == "backdate":
                checks = [
                    later
                    for later in operations[
                        i + 1 : bisect_right(times, grant.timestamp + 30)
                    ]
                    if later[2].family == "inspect-time"
                    and later[2].arguments[-1] == f.arguments[-1]
                ]
                if len(checks) == 1 and _protected_target(f.arguments[-1]):
                    # Authorization and program launch are directly observed.
                    # The inspection demonstrates intent to verify the change,
                    # but it does not disclose the resulting filesystem mtime.
                    for row in (grant, child):
                        row.corroborated_signals.append(
                            (
                                "TA0005",
                                84,
                                "interactive-extreme-backdate-then-inspection",
                            )
                        )
                elif _protected_target(f.arguments[-1]):
                    _candidate(
                        grant,
                        [child],
                        "TA0005",
                        72,
                        "privileged-backdate",
                        "Interactive user requested an explicit mtime decades in the past. File outcome is unknown.",
                        review_context,
                    )
            elif review_context and f.family in {
                "kernel",
                "distribution",
                "interfaces",
            }:
                near = operations[bisect_left(times, grant.timestamp - 30) : i + 1]
                families = {}
                for _, peer, prior in near:
                    if (
                        prior.family in {"kernel", "distribution", "interfaces"}
                        and prior.family != f.family
                    ):
                        families[prior.family] = peer
                if len(families) == 2:
                    _candidate(
                        child,
                        [grant, *families.values()],
                        "TA0007",
                        74,
                        "privileged-host-enumeration",
                        "Same interactive operator queried kernel, OS release and interfaces within 30 seconds. Administration is plausible.",
                        review_context,
                    )

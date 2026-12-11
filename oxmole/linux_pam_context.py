"""Verify an interactive web-account privilege transition with PAM and native audit."""

from __future__ import annotations

import posixpath
import re
import shlex
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from .audit_context import AUDIT_FIELDS, AUDIT_LOG, _boot
from .linux_pam_shadow import refine_shadow_requests

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


ACCOUNT = r"[a-z_][a-z0-9_.-]{0,62}\$?"
WEB_USERS = {"www-data", "www", "http", "httpd", "nginx", "apache", "apache2", "lighttpd"}
TTY = r"/dev/pts/[0-9]{1,6}"
AUTH = re.compile(r"^([A-Z][a-z]{2}) +([0-9]{1,2}) (\d\d:\d\d:\d\d) ([\w.-]+) "
                  r"(su|sudo)(?:\[([0-9]{1,10})\])?:\s*(.{1,1200})$")
SU_SUCCESS = re.compile(rf"Successful su for ({ACCOUNT}) by ({ACCOUNT})$")
SU_TTY = re.compile(rf"\+ ({TTY}) ({ACCOUNT}):({ACCOUNT})$")
SU_PAM = re.compile(rf"pam_unix\(su(?:-l)?:session\): session opened for user ({ACCOUNT}) by \(uid=(\d{{1,10}})\)$")
SUDO = re.compile(rf"({ACCOUNT})\s+: TTY=(pts/[0-9]{{1,6}}) ; PWD=(/[^;]{{0,350}}) ; USER=root ; COMMAND=(/.{{1,700}}|list)$")
AUTH_LOG = re.compile(r"(?:auth\.log|secure)(?:\.[0-9]{1,4})?$")
SU_CLOSED = re.compile(rf"pam_unix\(su(?:-l)?:session\): session closed for user ({ACCOUNT})$")
NATIVE = re.compile(r"^(?:node=([\w.-]+) )?type=(USER_AUTH|USER_ACCT|CRED_ACQ|USER_START|USER_END|USER_CMD) "
                    r"msg=audit\((\d{9,10}\.\d{1,6}):(\d{1,16})\): (.{1,1200})$")
SU_OP = {"USER_AUTH": "PAM:authentication", "USER_ACCT": "PAM:accounting",
         "CRED_ACQ": "PAM:setcred", "USER_START": "PAM:session_open"}
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


@dataclass(frozen=True, slots=True)
class PamFact:
    role: str
    host: str
    pid: str
    user: str = ""
    origin: str = ""
    tty: str = ""
    uid: str = ""
    wall: tuple = ()
    stamp: float = 0.
    command: tuple = ()
    serial: int = 0
    audit_event: tuple = ()
    account_session: tuple = ()
    stream: tuple = ()
    boot: str = ""


def _request(cwd: str, command: str) -> tuple:
    if not cwd.startswith("/") or ".." in cwd.split("/"):
        return ()
    try:
        args = shlex.split(command)
    except ValueError:
        return ()
    if not args or len(args) > 64:
        return ()
    head = args[0]
    if "/" in head:
        if posixpath.dirname(head) not in {"/bin", "/usr/bin", "/sbin", "/usr/sbin"}:
            return ()
        head = posixpath.basename(head)
    return cwd, head, *args[1:]


def _source(host: str) -> str:
    return host.lower().rstrip(".").replace("_", "-")


def pam_switch_fact(event: Event, record: dict, review_context: bool = False, *, local_stamp=None) -> PamFact | None:
    if event.source not in {"text", "syslog"}:
        return None
    parts = event.path.split("/")
    if len(parts) < 3 or parts[0] != "data":
        return None
    name, host = parts[-1], parts[1]
    line = record.get("raw_text")
    if not isinstance(line, str) or len(line) > 1800:
        return None
    if AUTH_LOG.fullmatch(name):
        if (" su[" not in line and " sudo" not in line) or not (match := AUTH.fullmatch(line)):
            return None
        month, day, time, node, program, pid, body = match.groups()
        if _source(host) != _source(node) or month not in MONTHS:
            return None
        wall = MONTHS.index(month) + 1, int(day), time
        boot = _boot(str(record.get("boot_id", "")).lower())
        stream = (*local_stamp[1], boot) if local_stamp and boot is not None else ()
        if program == "sudo":
            if (sudo := SUDO.fullmatch(body)) and (command := _request(sudo[3], sudo[4])):
                return PamFact("sudo-auth", host, pid or "", sudo[1], tty="/dev/" + sudo[2], wall=wall, command=command, stream=stream)
        elif pid and int(pid) > 1:
            if (success := SU_SUCCESS.fullmatch(body)) and success[2] in WEB_USERS and success[1] != success[2]:
                return PamFact("su-success", host, pid, success[1], origin=success[2], wall=wall, stream=stream)
            if (terminal := SU_TTY.fullmatch(body)) and terminal[2] in WEB_USERS and terminal[3] != terminal[2]:
                return PamFact("su-tty", host, pid, terminal[3], origin=terminal[2], tty=terminal[1], wall=wall, stream=stream)
            if pam := SU_PAM.fullmatch(body):
                return PamFact("su-pam", host, pid, pam[1], uid=pam[2], wall=wall, stream=stream)
            if closed := SU_CLOSED.fullmatch(body):
                return PamFact("su-closed", host, pid, closed[1], wall=wall, stream=stream)
        return None
    if not AUDIT_LOG.fullmatch(name) or not (native := NATIVE.fullmatch(line)):
        return None
    node, kind, stamp, serial, body = native.groups()
    outer, sep, inner = body.partition(" msg='")
    if (node and _source(node) != _source(host)) or not sep or not inner.endswith("'"):
        return None
    fields = {}
    for key, quoted, bare in AUDIT_FIELDS.findall(outer + " " + inner[:-1]):
        if key in fields:
            return None
        fields[key] = quoted or bare
    pid, uid, tty = (fields.get(key, "") for key in ("pid", "uid", "terminal"))
    if not re.fullmatch(r"[1-9]\d{0,9}", pid) or fields.get("res") != "success":
        return None
    if kind == "USER_CMD" and tty.startswith("pts/"):
        tty = "/dev/" + tty
    if not re.fullmatch(TTY, tty):
        return None
    when = float(stamp)
    supplied = _boot(str(record.get("boot_id", "")).lower())
    emitted = _boot(fields.get("boot_id", "").lower())
    if supplied is None or emitted is None or supplied and emitted and supplied != emitted:
        return None
    boot = supplied or emitted
    target, exe = fields.get("acct", ""), fields.get("exe", "")
    daemon = fields.get("auid") in {"4294967295", "-1", "unset"}
    if (daemon and kind in SU_OP and exe in {"/bin/su", "/usr/bin/su"} and re.fullmatch(ACCOUNT, target) and
            re.fullmatch(r"[1-9]\d{0,9}", uid) and int(uid) < 4294967295 and fields.get("op") == SU_OP.get(kind)):
        return PamFact(kind, host, pid, target, tty=tty, uid=uid, stamp=when, serial=int(serial), boot=boot)
    if (kind in {"USER_START", "USER_END"} and exe in {"/bin/su", "/usr/bin/su", "/usr/sbin/sshd", "/bin/login"} and
            fields.get("op") in {"PAM:session_open", "PAM:session_close"}):
        return PamFact("terminal-boundary", host, pid, target, tty=tty, stamp=when)
    if not daemon and not review_context:
        return None
    scope = {}
    if review_context and kind in {"USER_CMD", "USER_START"}:
        outer_boot = fields.get("boot_id", "")
        source_boot = record.get("boot_id", "")
        if isinstance(source_boot, str):
            boot = _boot((source_boot or outer_boot).lower())
            login = tuple(fields.get(k, "") for k in ("auid", "ses"))
            if (boot is not None and (not outer_boot or _boot(outer_boot.lower()) == boot) and
                    re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,252}", host) and
                    all(v in {"unset", "-1"} or re.fullmatch(r"[0-9]{1,10}", v) for v in login)):
                sec, frac = stamp.split(".")
                key = (host, (node or host).casefold(), ("audit-log", host), boot, sec, frac.ljust(9, "0"), serial)
                scope = {"audit_event": key, "account_session": login, "serial": int(serial)}
    if (exe in {"/bin/sudo", "/usr/bin/sudo"} and kind == "USER_START" and
            fields.get("op") == "PAM:session_open" and target == "root" and uid == "0"):
        return PamFact("sudo-root" if daemon else "review-sudo-root", host, pid, "root", tty=tty, stamp=when, **scope)
    if kind == "USER_CMD" and re.fullmatch(r"[1-9]\d{0,9}", uid) and int(uid) < 4294967295:
        command = fields.get("cmd", "")
        if re.fullmatch(r"(?:[a-fA-F0-9]{2})+", command):
            try:
                command = bytes.fromhex(command).decode("utf-8")
            except UnicodeDecodeError:
                return None
        if request := _request(fields.get("cwd", ""), command):
            return PamFact("sudo-cmd" if daemon else "review-sudo-cmd", host, pid, tty=tty, uid=uid,
                           stamp=when, command=request, boot=boot, **scope)
    return None


def _wall(stamp: int) -> tuple:
    dt = datetime.fromtimestamp(stamp, timezone.utc)
    return dt.month, dt.day, dt.strftime("%H:%M:%S")


def refine_pam_switches(records: list[tuple[Observation, PamFact]]) -> None:
    if not any(f.role == "su-success" for _, f in records):
        return
    refine_shadow_requests(records)
    switches, sessions, sudo_lines, roots = (defaultdict(list) for _ in range(4))
    years, boundaries = defaultdict(set), defaultdict(list)
    commands = []
    for row, fact in records:
        if fact.role in {"review-sudo-root", "review-sudo-cmd"}:
            continue
        if fact.stamp:
            date = datetime.fromtimestamp(fact.stamp, timezone.utc)
            years[fact.host, date.month, date.day].add(date.year)
        if fact.role in {"terminal-boundary", "USER_START"}:
            boundaries[fact.host, fact.tty].append(fact.stamp)
        if fact.role in SU_OP:
            switches[fact.host, fact.pid, fact.user, fact.tty, fact.uid].append((row, fact))
        elif fact.role in {"su-success", "su-pam", "su-tty"}:
            sessions[fact.host, fact.pid, fact.user, fact.wall].append((row, fact))
        elif fact.role == "sudo-auth":
            sudo_lines[fact.host, fact.tty, fact.wall, fact.command].append((row, fact))
        elif fact.role == "sudo-root":
            roots[fact.host, fact.tty, fact.pid].append((row, fact))
        elif fact.role == "sudo-cmd":
            commands.append((row, fact))
    verified = defaultdict(list)
    for row, cmd in commands:
        opens = [(r, f) for r, f in roots[cmd.host, cmd.tty, cmd.pid] if 0 <= f.stamp - cmd.stamp <= 2]
        wall = _wall(int(cmd.stamp))
        if len(years[cmd.host, wall[0], wall[1]]) != 1:
            continue
        entries = sudo_lines[cmd.host, cmd.tty, wall, cmd.command]
        if len(opens) == len(entries) == 1 and (not entries[0][1].pid or entries[0][1].pid == cmd.pid):
            verified[cmd.host, cmd.tty, entries[0][1].user].append((cmd.stamp, [row, opens[0][0], entries[0][0]]))
    for (host, pid, user, tty, uid), ops in switches.items():
        by_role = {f.role: f.stamp for _, f in ops}
        if len(ops) != 4 or by_role.keys() != SU_OP.keys():
            continue
        start, end = by_role["USER_AUTH"], by_role["USER_START"]
        if not (start <= by_role["USER_ACCT"] <= by_role["CRED_ACQ"] <= end <= start + 5):
            continue
        serials = {f.role: f.serial for _, f in ops}
        if not (serials["USER_AUTH"] < serials["USER_ACCT"] < serials["CRED_ACQ"] < serials["USER_START"]):
            continue
        candidates = []
        for second in range(int(start) - 1, int(end) + 2):
            wall = _wall(second)
            if len(years[host, wall[0], wall[1]]) == 1:
                candidates.extend(sessions[host, pid, user, wall])
        roles = {f.role: f for _, f in candidates}
        if (len(candidates) != 3 or set(roles) != {"su-success", "su-tty", "su-pam"} or
                roles["su-tty"].tty != tty or roles["su-tty"].origin != roles["su-success"].origin or
                roles["su-pam"].uid != uid):
            continue
        downstream = [rows for stamp, rows in verified[host, tty, user] if 0 <= stamp - end <= 90 and
                      not any(end < boundary <= stamp for boundary in boundaries[host, tty])]
        if user != "root" and not downstream:
            continue
        for row, _ in ops + candidates:
            row.corroborated_signals.append(("TA0004", 86, "web-service-interactive-account-switch"))
        for group in downstream:
            for row in group:
                row.corroborated_signals.append(("TA0004", 89, "verified-root-session-after-web-account-switch"))

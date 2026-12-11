"""Attribute local account creation and any subsequent SSH session independently."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime
from ipaddress import ip_address
from itertools import chain
import re

from .linux_account_audit import ACCOUNT, LOGIN_SHELLS, NUMBER, TOOLS, _fields, _principal, _request, _tty
from .linux_sudo_context import AUTH as SUDO_AUTH
from .native_linux_audit import BOOT, CALLS, HOST, NativeAuditCollector, _native_audit_header
from .linux_account_wall import wall_chains
from .linux_first_login import FirstLoginCommands

AUDIT = re.compile(r"^(?:node=([\w.-]{1,253})\s+)?type=(SYSCALL|EXECVE|PROCTITLE|ADD_USER|DEL_USER|USER_MGMT)\s+"
                   r"msg=audit\((\d{9,11})\.(\d{1,9}):(\d{1,16})\):\s+(.+)$")
ISO = r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)"
SYSLOG = re.compile(rf"^({ISO}) "
                    r"([A-Za-z0-9_.-]{1,253}) (useradd|userdel|usermod|sshd(?:-session)?)\[([1-9]\d{0,8})\]: (.+)$")
WALL_PREFIX = re.compile(r"^(?:<\d{1,3}>)?([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) "
                         r"([A-Za-z0-9_.-]{1,253}) ")
WALL_BODY = re.compile(r"(useradd|userdel|usermod|sshd(?:-session)?)\[([1-9]\d{0,8})\]: (.+)$")
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
AUTH_FILE = re.compile(r"(?:auth\.log|secure|syslog|messages)(?:\.\d+)?")
RFC5424 = re.compile(rf"^<\d{{1,3}}>1 ({ISO}) ([\w.-]{{1,253}}) (useradd|userdel|usermod|sshd(?:-session)?|sudo) "
                     r"([1-9]\d{0,8}) [!-~]{1,32} (?:-|(?:\[(?:[^\]\\\r\n]|\\.)*\])+) (.+)$")
NEW_USER = re.compile(rf"new user: name=({ACCOUNT.pattern}), UID=(\d{{1,10}}), GID=\d{{1,10}}, "
                      r"home=(/[^,\r\n]{0,255}), shell=(/[\w./-]+)(?:, from=[^,\r\n]{1,255})?")
ACCEPTED = re.compile(rf"Accepted (?:password|keyboard-interactive/pam|publickey) for ({ACCOUNT.pattern}) "
                      r"from ([0-9a-fA-F:.]+) port ([1-9]\d{0,4}) ssh2"
                      r"(?:[:] [A-Za-z0-9@./:+_=-]{1,48} [A-Za-z0-9/+_:=-]{1,200})?")
PAM_OPEN = re.compile(rf"pam_unix\(sshd:session\): session opened for user ({ACCOUNT.pattern})\(uid=(\d{{1,10}})\) "
                      r"by (?:root)?\(uid=0\)")
PAM_NAME = re.compile(rf"pam_unix\(sshd:session\): session opened for user ({ACCOUNT.pattern}) by (?:root)?\(uid=0\)")
AUDIT_MARKERS = ("useradd", "useradd".encode().hex(), "type=DEL_USER ", "type=ADD_USER ", "type=USER_MGMT ")
AUTH_MARKERS = ("new user: name=", "Accepted ", "session opened for user ", "delete user '", "change user ",
                "failed adding user '", "session closed for user ", "COMMAND=")


@dataclass(frozen=True, slots=True)
class Fact:
    ident: str
    kind: str
    clock: float
    pid: str = ""
    user: str = ""
    uid: str = ""
    detail: str = ""
    actor: tuple = ()
    key: tuple = ()
    local: tuple = ()
    login: tuple = ()
    fingerprint: str = ""
    home: str = ""
    argv: tuple = ()  # LAUREL can put syscall and operands on one physical input line.


def _recorded_login(auid, session, tty):
    def clean(value):
        return "" if value in {None, "", "-1", "unset", "(none)", "4294967295", "?"} else value
    return clean(auid), clean(session), _tty(tty or "") or clean(tty)


def _operator(auid, session, tty):
    if auid == "0" and NUMBER.fullmatch(session) and int(session) < 4294967295 and (terminal := _tty(tty)):
        return auid, session, terminal
    return _principal(auid, session, tty)


def _process_ids(pid, ppid):
    # PID zero is the kernel idle task. Linux pid_max is at most 2^22.
    return (NUMBER.fullmatch(pid) and NUMBER.fullmatch(ppid) and 0 < int(pid) < 1 << 22 and
            int(ppid) < 1 << 22 and int(pid) != int(ppid))


def _operands(argv):
    if len(argv) < 2 or argv[0] not in {"useradd", *TOOLS["useradd"]}:
        return ()
    user = argv[-1]
    if not ACCOUNT.fullmatch(user) or user == "root":
        return ()
    system = _request("useradd", argv)
    if system:
        option = "-s" if "-s" in argv else "--shell"
        return user, system[2], argv[argv.index(option) + 1], "system"
    options, duplicate, shell, uid = iter(argv[1:-1]), False, "", ""
    extra_options = False
    for arg in options:
        if arg in {"-o", "--non-unique"} and not duplicate:
            duplicate = True
        elif arg in {"-u", "--uid"} and not uid:
            uid = next(options, "")
            if not NUMBER.fullmatch(uid) or int(uid) >= 4294967295:
                return ()
        elif arg in {"-s", "--shell"} and not shell:
            shell = next(options, "")
            if shell not in LOGIN_SHELLS:
                return ()
        elif arg in {"-d", "--home-dir", "-c", "--comment", "-g", "--gid", "-G", "--groups"}:
            value = next(options, "")
            if not value or value.startswith("-") or len(value) > 250 or not value.isprintable():
                return ()
            extra_options = True
        elif arg not in {"-m", "--create-home", "-M", "--no-create-home", "-N", "--no-user-group", "-r", "--system"}:
            return ()
        elif arg in {"-r", "--system"}:
            extra_options = True
    return user, uid, shell, "root-alias" if duplicate and uid == "0" and not extra_options else "ordinary"


def _audit_fact(ident, event, record):
    header = _native_audit_header(event, record, AUDIT)
    if not header:
        return
    key, kind, body = header
    scope = key[0], key[1], key[3]
    args = dict(ident=ident, clock=int(key[-3]) + int(key[-2]) / 1e9, key=key)
    if kind in {"SYSCALL", "EXECVE", "PROCTITLE"}:
        if kind == "SYSCALL" and (f := _fields(body)) and (
            (f.get("arch"), f.get("syscall")) in {("c000003e", "231"), ("40000003", "252"), ("c00000b7", "94")}
            and f.get("exe") in TOOLS["useradd"] and f.get("euid") == "0"
            and NUMBER.fullmatch(f.get("pid", "")) and f.get("success") == "yes"
            and re.fullmatch(r"[0-9a-fA-F]{1,16}", f.get("a0", ""))
        ):
            status = "exit-ok" if int(f["a0"], 16) == 0 else "invalid"
            principal = _operator(f.get("auid", ""), f.get("ses", ""), f.get("tty", ""))
            return scope, Fact(kind=status, pid=f["pid"], actor=principal, detail=f["exe"], **args)
        part = NativeAuditCollector._part(kind, body)
        if not part:
            if (kind == "SYSCALL" and f and CALLS.get(f.get("arch"), {}).get(f.get("syscall")) == "exec"
                    and f.get("success") == "yes" and f.get("exit") == "0"
                    and f.get("euid") == "0" and f.get("exe") in TOOLS["useradd"] and NUMBER.fullmatch(f.get("pid", ""))
                    and NUMBER.fullmatch(f.get("ppid", ""))
                    and all(f.get(k, "unset") in {"unset", "-1", "4294967295"} for k in ("auid", "ses"))):
                return scope, Fact(kind=kind, pid=f["pid"], detail=f["exe"],
                                   login=_recorded_login(f.get("auid"), f.get("ses"), f.get("tty")), **args)
            return
        if kind == "SYSCALL":
            call, image, pid, ppid, auid, session, tty, _, euid = part
            if call == "exec" and image in TOOLS["useradd"] and euid == "0" and _process_ids(pid, ppid):
                return scope, Fact(kind=kind, pid=pid, actor=_operator(auid, session, tty), detail=image,
                                   login=_recorded_login(auid, session, tty), **args)
        elif part[0] in {"useradd", *TOOLS["useradd"]}:
            return scope, Fact(kind=kind, actor=tuple(part), **args)
        return
    outer, sep, inner = body.partition(" msg='")
    if not sep or not inner.endswith("'") or not (actor := _fields(outer)):
        return
    # Shadow audit records can put an unquoted multiword value such as
    # "deleting user" before the remaining named fields.
    op = re.fullmatch(r"op=([^=\r\n]+?) (?=[a-z_][a-z_0-9]*=)(.+)", inner[:-1])
    if not op or not (result := _fields(op[2])):
        return
    return _account_effect(scope, args, kind, actor, op[1], result)


def _account_effect(scope, args, kind, actor, operation, result):
    if result.get("res") != "success":
        if (kind in {"ADD_USER", "USER_MGMT"} and
                result.get("exe") in TOOLS["useradd"] and NUMBER.fullmatch(actor.get("pid", ""))):
            return scope, Fact(kind="invalid", pid=actor["pid"], user=result.get("acct", ""), **args)
        return
    user, uid = result.get("acct", ""), result.get("id", "")
    if user and not ACCOUNT.fullmatch(user) or uid and (not NUMBER.fullmatch(uid) or int(uid) >= 4294967295):
        return
    if kind == "DEL_USER" or kind == "USER_MGMT" and operation in {"rename", "changing-name", "change-name"}:
        return scope, Fact(kind="boundary", user=user, uid=uid, **args)
    if kind != "ADD_USER" or not (user or uid):
        return
    image, pid = result.get("exe", ""), actor.get("pid", "")
    if (operation not in {"adding user", "add-user"} or image not in TOOLS["useradd"] or
            actor.get("uid") != "0" or not NUMBER.fullmatch(pid)):
        return scope, Fact(kind="boundary", user=user, uid=uid, **args)
    principal = _operator(actor.get("auid", ""), actor.get("ses", ""), result.get("terminal", ""))
    return scope, Fact(kind=kind, pid=pid, user=user, uid=uid, actor=principal, detail=image,
                       login=_recorded_login(actor.get("auid"), actor.get("ses"), result.get("terminal")), **args)


def _wall_prefix(clocks, event, record, raw):
    if not raw or not (raw[0].isupper() or raw[0] == "<") or not AUTH_FILE.fullmatch(event.path.rsplit("/", 1)[-1]):
        return None
    marker = WALL_PREFIX.match(raw)
    path = record.get("_source_path")
    if not marker or not isinstance(path, str):
        return None
    month, day, hh, mm, ss, machine = marker.groups()
    if month not in MONTHS or int(hh) >= 24 or int(mm) >= 60 or int(ss) >= 60:
        return None
    try:
        ordinal = date(2000, MONTHS.index(month) + 1, int(day)).timetuple().tm_yday
    except ValueError:
        return None
    seconds = int(hh) * 3600 + int(mm) * 60 + int(ss)
    path = path.replace("\\", "/")
    key = path, machine.casefold()
    previous = clocks.get(key)
    if previous is None and len(clocks) >= 256:
        return None
    segment = previous[2] + (ordinal != previous[0] or seconds < previous[1]) if previous else 0
    clocks[key] = ordinal, seconds, segment
    return machine, (path, ordinal, segment), seconds, marker.end()


def _syslog_fact(ident, event, record, raw, local_stamp=None):
    path = event.path.split("/")
    if (len(path) < 3 or path[0] != "data" or not HOST.fullmatch(path[1]) or
            any(component in {"", ".", ".."} for component in path) or
            not AUTH_FILE.fullmatch(path[-1])):
        return
    if envelope := RFC5424.fullmatch(raw):
        stamp, machine, app, pid, body = envelope.groups()
        raw = f"{stamp} {machine} {app}[{pid}]: {body}"
    sudo = SUDO_AUTH.fullmatch(raw) if "COMMAND=" in raw else None
    match = SYSLOG.fullmatch(raw)
    wall = WALL_BODY.fullmatch(raw, local_stamp[3]) if local_stamp and not (sudo or match) else None
    if not (sudo or match or wall):
        return
    local = ()
    if sudo:
        stamp = raw.split(" ", 1)[0]
        machine, user, tty, _, command = sudo.groups()
        if not re.fullmatch(ISO, stamp) or not ACCOUNT.fullmatch(user):
            return
        argv = tuple(command.split())
        if not argv or argv[0] not in TOOLS["useradd"] or not ACCOUNT.fullmatch(argv[-1]):
            return
        app, pid, body = "sudo", "", ""
    elif match:
        stamp, machine, app, pid, body = match.groups()
    else:
        machine, local, clock, _ = local_stamp
        app, pid, body = wall.groups()
    boot = str(record.get("boot_id") or "").lower().replace("-", "")
    if boot and not BOOT.fullmatch(boot):
        return
    if not local:
        try:
            clock = datetime.fromisoformat(stamp).timestamp()
        except (ValueError, OverflowError, OSError):
            return
    scope = path[1], machine.casefold(), boot
    args = dict(ident=ident, clock=clock, pid=pid, local=local)
    if sudo:
        return scope, Fact(kind="sudo", user=argv[-1], detail=user, actor=argv, **args)
    if app == "useradd" and (m := NEW_USER.fullmatch(body)) and int(m[2]) < 4294967295:
        return scope, Fact(kind="new-user", user=m[1], uid=m[2], home=m[3], detail=m[4], **args)
    if app == "useradd" and (m := re.fullmatch(rf"failed adding user '({ACCOUNT.pattern})', exit code: [1-9]\d*", body)):
        return scope, Fact(kind="invalid", user=m[1], **args)
    if app == "userdel" and (m := re.fullmatch(rf"delete user '({ACCOUNT.pattern})'", body)):
        return scope, Fact(kind="boundary", user=m[1], **args)
    if app == "usermod" and body.startswith("change user "):
        return scope, Fact(kind="boundary", **args)
    if app not in {"sshd", "sshd-session"}:
        return
    if m := ACCEPTED.fullmatch(body):
        try:
            remote = ip_address(m[2])
            remote = getattr(remote, "ipv4_mapped", None) or remote
        except ValueError:
            return
        if remote.is_loopback or remote.is_unspecified or remote.is_multicast or int(m[3]) > 65535:
            return
        fingerprint = ""
        if body.startswith("Accepted publickey "):
            digest = re.search(r" ssh2: (RSA|ED25519|ECDSA) (SHA256:[a-zA-Z0-9+/]{43})$", body)
            if digest:
                fingerprint = digest[1] + " " + digest[2]
        return scope, Fact(kind="accepted", user=m[1], detail=str(remote), fingerprint=fingerprint, **args)
    if m := PAM_OPEN.fullmatch(body):
        return scope, Fact(kind="session", user=m[1], uid=m[2], **args)
    if local and (m := PAM_NAME.fullmatch(body)):
        return scope, Fact(kind="session", user=m[1], **args)
    if local and (m := re.fullmatch(rf"pam_unix\(sshd:session\): session closed for user ({ACCOUNT.pattern})", body)):
        return scope, Fact(kind="ssh-close", user=m[1], **args)


def _request_for(start, words):
    if start.argv:
        return _operands(start.argv) if start.actor and not words else ()
    if (not start.actor or not words or len({w.kind for w in words}) != len(words)
            or len({w.actor for w in words}) != 1):
        return ()
    return _operands(words[0].actor)


def _same_result(start, fact, target):
    user, uid, shell, _ = target
    if fact.user and fact.user != user or uid and fact.uid and uid != fact.uid:
        return False
    if fact.kind in {"ADD_USER", "exit-ok"}:
        return (start.actor == fact.actor and start.detail == fact.detail and start.key[:4] == fact.key[:4]
                and int(start.key[-1]) < int(fact.key[-1]))
    return fact.kind == "new-user" and (not shell or shell == fact.detail)


def _login(user, uid, since, bounds, by_user, by_pid, same):
    auths = sorted((a for a in by_user[user] if 0 < a.clock - since <= 900), key=lambda a: (a.clock, a.ident))
    partial = None
    for auth in auths:
        matching = [p for p in by_pid[auth.pid] if p.kind == "session" and 0 <= p.clock - auth.clock <= 30]
        opened = matching[0] if (uid and len(matching) == 1 and matching[0].user == user
                                  and matching[0].uid == uid) else None
        end = opened.clock if opened else auth.clock
        competing = [p for p in by_pid[auth.pid] if p.kind == "accepted" and 0 <= end - p.clock <= 30]
        if len(competing) != 1 or competing[0] != auth:
            continue
        if any(p not in same and since <= p.clock <= end and
               (p.user == user or not p.user and (not p.uid or not uid or p.uid == uid)) for p in bounds):
            continue
        if opened:
            return auth, opened
        partial = partial or auth
    return partial, None


def _evidence(fact, user):
    if fact.kind == "accepted":
        return f"SSHD accepted authentication for {fact.user} from {fact.detail}, process {fact.pid}."
    if fact.kind == "session":
        uid = f"UID {fact.uid}, " if fact.uid else ""
        return f"PAM opened an SSH session for {fact.user}, {uid}process {fact.pid}."
    if fact.kind == "ADD_USER":
        return f"Audit ADD_USER reports success for {fact.user or user}, process {fact.pid}, UID {fact.uid or 'unspecified'}."
    if fact.kind == "new-user":
        return f"Shadow-utils reported the proposed account {fact.user}, UID {fact.uid}, shell {fact.detail}, process {fact.pid}."
    if fact.kind == "sudo":
        return f"Sudo recorded {fact.detail}'s authorized useradd request for {user}. The child PID is unknown."
    if fact.kind == "SYSCALL":
        login = f" under login {fact.actor[0]}" if fact.actor else " with no verified initiating login"
        detail = f"Audit recorded {fact.detail} starting as process {fact.pid}{login}."
        if fact.argv:
            detail += f" The same LAUREL event contains the EXECVE arguments for {user}."
        return detail
    if fact.kind == "exit-ok":
        return f"Audit recorded useradd process {fact.pid} exiting with status zero."
    return f"Audit {fact.kind} contains useradd operands for {user}."


def _stage_links(index, created, start, witnesses, auth, opened):
    requests = [p for p in witnesses if p.kind in {"SYSCALL", "EXECVE", "PROCTITLE", "sudo"}]
    reports = [created, *(p for p in witnesses if p.kind in {"ADD_USER", "new-user", "exit-ok"})]
    updates = defaultdict(list)

    def link(origin, dest, relation):
        if dest and origin.ident != dest.ident:
            updates[origin.ident].append((dest.ident, relation))

    for req in requests:
        prefix = "name-time-" if start.kind == "sudo" else "pid-account-" if created.local else ""
        for report in reports:
            # The two native records share an observed process even when the
            # linked auth.log wall clock lacks a year or timezone.
            level = prefix if report.local or start.kind == "sudo" else ""
            link(req, report, level + ("observed-process-exit" if report.kind == "exit-ok" else "reported-account-creation"))
        link(req, auth, prefix + "later-account-authentication")
        link(req, opened, prefix + "later-account-session")
    for report in reports:
        prefix = "same-file-" if report.local else "pid-account-" if created.local else ""
        link(report, auth, prefix + "later-account-authentication")
        link(report, opened, prefix + "later-account-session")
    if auth:
        link(auth, opened, "same-sshd-session")
    for origin, edges in updates.items():
        row = index[origin]
        row.account_links = tuple(dict.fromkeys((*row.account_links, *edges)))


class AccountLinkCollector:
    def __init__(self, review_context=False):
        self.review = review_context
        self.scopes = {}
        self.wall_scopes = {}
        self.wall_clocks = {}
        self.first_login = FirstLoginCommands()

    def feed(self, ident, event, record):
        raw = record.get("raw_text")
        if "ID" in record or isinstance(raw, str) and raw.startswith("{"):
            from .linux_laurel import laurel_account_fact

            if parsed := laurel_account_fact(ident, record):
                self._add(*parsed)
            return
        if event.source not in {"text", "syslog"}:
            return
        if not isinstance(raw, str) or len(raw) > 16384:
            return
        local_stamp = _wall_prefix(self.wall_clocks, event, record, raw)
        if local_stamp:
            self.first_login.feed(ident, raw, local_stamp, record.get("boot_id", ""))
        if "type=" in raw and "msg=audit(" in raw:
            if not any(tag in raw for tag in AUDIT_MARKERS):
                return
            parsed = _audit_fact(ident, event, record)
        elif any(tag in raw for tag in AUTH_MARKERS):
            parsed = _syslog_fact(ident, event, record, raw, local_stamp)
        else:
            return local_stamp
        if not parsed:
            return local_stamp
        self._add(*parsed)
        return local_stamp

    def _add(self, scope, fact):
        scopes = self.wall_scopes if fact.local else self.scopes
        if scope not in scopes:
            if len(scopes) >= 64:
                return
            scopes[scope] = []
        parts = scopes[scope]
        if parts is not None:
            if len(parts) < 2048:
                parts.append(fact)
            else:
                scopes[scope] = None

    @staticmethod
    def _chains(parts):
        args, starts, effects, auth_user, auth_pid, grants = (defaultdict(list) for _ in range(6))
        bounds = []
        seen_parts, conflicts = set(), set()
        for p in parts:
            if p.key:
                identity = (p.key, p.kind)
                if identity in seen_parts or p.kind == "invalid":
                    conflicts.add(p.key)
                seen_parts.add(identity)
            if p.kind in {"EXECVE", "PROCTITLE"}:
                args[p.key].append(p)
            elif p.kind == "SYSCALL":
                starts[p.pid].append(p)
            elif p.kind == "sudo":
                grants[p.user].append(p)
            elif p.kind in {"new-user", "ADD_USER", "invalid", "exit-ok"}:
                effects[p.pid].append(p)
                if p.kind != "exit-ok":
                    bounds.append(p)
            elif p.kind == "boundary":
                bounds.append(p)
            else:
                auth_pid[p.pid].append(p)
                if p.kind == "accepted":
                    auth_user[p.user].append(p)
        for pid, results in effects.items():
            for created in results:
                if created.kind not in {"new-user", "ADD_USER"}:
                    continue
                candidates = [p for p in starts[pid] if 0 <= created.clock - p.clock <= 20]
                if not candidates and created.kind == "new-user":
                    allowed = [p for p in grants[created.user] if 0 <= created.clock - p.clock <= 20]
                    if len(allowed) != 1 or not (target := _operands(allowed[0].actor)):
                        continue
                    grant = allowed[0]
                    # Name/time alone cannot identify a sudo child PID. If the
                    # same account was touched again, abstain even from this link.
                    relevant = [p for p in bounds if grant.clock <= p.clock <= created.clock + 900 and
                                (p.user == created.user or not p.user and (not p.uid or p.uid == created.uid))]
                    if relevant != [created] or not _same_result(grant, created, target):
                        continue
                    auth, opened = _login(created.user, created.uid, created.clock, bounds, auth_user, auth_pid, [created])
                    witnesses = [grant, *(p for p in (auth, opened) if p)]
                    if len({p.ident for p in [created, *witnesses]}) == len(witnesses) + 1:
                        yield created, grant, witnesses, target, created.uid, auth, opened
                    continue
                if len(candidates) != 1:
                    continue
                start = candidates[0]
                words = args[start.key]
                if start.key in conflicts or not (target := _request_for(start, words)):
                    continue
                same = [p for p in results if 0 <= p.clock - start.clock <= 20]
                if (any(p.key in conflicts for p in same) or len({p.kind for p in same}) != len(same) or
                        not all(_same_result(start, p, target) for p in same)):
                    continue
                if any(p.kind == "exit-ok" and p.clock < created.clock for p in same):
                    continue
                # Distinct representations of the same completed account change.
                if created.kind == "new-user" and any(p.kind == "ADD_USER" for p in same):
                    continue
                uids = {p.uid for p in same if p.uid}
                if len(uids) > 1:
                    continue
                uid = next(iter(uids), target[1] if any(p.kind == "exit-ok" for p in same) else "")
                since = max(p.clock for p in same)
                barriers = [p for p in bounds if p not in same and start.clock <= p.clock <= since and
                            (not p.user or p.user == target[0])]
                if barriers:
                    def after_creation(p):
                        return p.clock > created.clock or (p.clock == created.clock and p.key and created.key and
                               p.key[:-1] == created.key[:-1] and int(p.key[-1]) > int(created.key[-1]))

                    if created.kind != "ADD_USER" or not all(after_creation(p) for p in barriers):
                        continue
                    # A later deletion can precede a delayed shadow or exit record.
                    # Keep the already observed ADD_USER, end its witness window here.
                    cutoff = min(p.clock for p in barriers)
                    same = [p for p in same if p == created or p.clock < cutoff]
                    uid = next((p.uid for p in same if p.uid), "")
                    since = max(p.clock for p in same)
                auth, opened = _login(target[0], uid, since, bounds, auth_user, auth_pid, same)
                witnesses = [start, *words, *(p for p in same if p != created)]
                if auth:
                    witnesses.append(auth)
                if opened:
                    witnesses.append(opened)
                if len({p.ident for p in [created, *witnesses]}) == len(witnesses) + 1:
                    yield created, start, witnesses, target, uid, auth, opened

    def chains(self, scope, include_wall):
        absolute = self.scopes.get(scope) or ()
        local = self.wall_scopes.get(scope)
        joins = wall_chains(local, absolute, _operands) if include_wall and local else ()
        return chain(self._chains(absolute), joins)

    def apply(self, rows):
        from .detection import Observation

        index = None
        for scope in dict.fromkeys((*self.scopes, *self.wall_scopes)):
            host = scope[1]
            for created, start, witnesses, target, uid, auth, opened in self.chains(scope, self.review):
                user, _, _, profile = target
                completed = bool(created.kind == "ADD_USER" and created.uid or any(p.kind == "exit-ok" for p in witnesses))
                explicit_alias = created.kind == "ADD_USER" and created.user == user and created.uid == "0"
                strong = (not created.local and start.kind == "SYSCALL" and profile == "root-alias" and uid == "0"
                          and (explicit_alias or opened is not None and completed))
                if not strong and not self.review:
                    continue
                if index is None:
                    index = {r.ident: r for r in rows}
                for p in [created, *witnesses] if self.review else [created]:
                    if p.ident not in index:
                        source = "laurel" if p.key and p.key[2][0] == "laurel-json" else "text" if p.key else "syslog"
                        row = Observation(p.ident, None if p.local else p.clock, source, host.split(".", 1)[0],
                                          "audit" if p.key else "auth", (p.kind, user), (), (), [], host_identity=host,
                                          operation=p.kind, review_only=p != created or not strong, audit_event=p.key)
                        rows.append(row)
                        index[p.ident] = row
                    # Generic syslog normalization stores only the short host.
                    # These exact physical rows carry the separately matched
                    # full emitter. Preserve any contradictory explicit FQDN.
                    if index[p.ident].host_identity in {"", host.split(".", 1)[0]}:
                        index[p.ident].host_identity = host
                root = index[created.ident]
                if strong:
                    root.review_only = False
                    reason = "confirmed-uid-zero-account-creation" if explicit_alias else "new-uid-zero-account-used-over-ssh"
                    root.corroborated_signals.append(("TA0003", 90, reason))
                if not self.review:
                    continue
                _stage_links(index, created, start, witnesses, auth, opened)
                anchor = created
                if root.review_group:
                    # The account-audit collector may have independently linked
                    # this creation to a password change. Keep that chain intact.
                    alt = next((p for p in reversed(witnesses) if not index[p.ident].review_group), None)
                    if not alt:
                        continue
                    root = index[alt.ident]
                    anchor = alt
                    witnesses = [created, *(p for p in witnesses if p != alt)]
                group = ("linux-account-use", host, root.ident)
                root.review_group = group
                root.review_role = "account-created-and-used" if opened else "account-created"
                root.review_activity = (anchor.kind, user)
                root.witnesses = tuple(dict.fromkeys((*root.witnesses, *(p.ident for p in witnesses))))
                if start.kind == "SYSCALL":
                    detail = _evidence(start, user)
                    if created.local:
                        detail += " Account name, process ID and account evidence agree across the two clocks."
                elif start.kind == "sudo":
                    detail = f"Sudo authorized {start.detail}'s request for {user}. The child process identity is unknown."
                else:
                    detail = f"The same auth file reports an account entry and SSH authentication for {user}."
                detail += (" The audit service reported a successful account addition." if created.kind == "ADD_USER" else
                           " Shadow-utils logged the proposed account database entry.")
                if any(p.kind == "exit-ok" for p in witnesses):
                    detail += " The same useradd process exited with status zero."
                if auth:
                    detail += f" SSHD accepted authentication for {user} from {auth.detail}."
                if opened:
                    detail += " " + _evidence(opened, user)
                else:
                    detail += " An SSH session has not been verified."
                root.review_note = (_evidence(anchor, user) + " " if anchor != created else "") + detail + " Administrative authorization is unknown."
                root.review_signals.append(("", 67, "observed-account-provisioning"))
                for p in witnesses:
                    peer = index[p.ident]
                    if not peer.review_group:
                        peer.review_group = group
                        peer.review_role = "account-use-witness"
                        peer.review_activity = (p.kind, user)
                        peer.review_note = _evidence(p, user)

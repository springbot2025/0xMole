"""Offer partial, physically indexed audit observations for investigation."""

from collections import defaultdict
from dataclasses import dataclass, field, replace
from hashlib import blake2s
from ipaddress import ip_address
from pathlib import PurePosixPath
import re

from .linux_account_audit import ACCOUNT, _fields, _outcome
from .linux_ausearch import account_change_identity, audit_wall_seconds, command_hint, interpreted_argv, interpreted_header, reported_account
from .native_linux_audit import NativeAuditCollector, _credential_store, _native_audit_header, _read_target


HEADER = re.compile(r"^(?:node=([A-Za-z0-9_.-]{1,253})\s+)?"
                    r"type=(EXECVE|PROCTITLE|SERVICE_START|SERVICE_STOP|ADD_USER|DEL_USER|USER_MGMT|USER_AUTH|USER_START|SYSCALL)\s+"
                    r"msg=audit\((\d{9,11})\.(\d{1,9}):(\d{1,16})\):\s+(.+)$")
UNIT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,150}")
CONTROL_SERVICES = {"auditd", "rsyslog", "syslog-ng", "systemd-journald", "firewalld", "nftables", "ufw"}
# Successful stops for these packaged logging and endpoint monitoring daemons
# warrant review even if only the service manager's state stream was exported.
MONITORED_SERVICES = CONTROL_SERVICES | {"auditbeat", "osqueryd", "falco", "wazuh-agent", "suricata", "zeek"}
MAX_CONTROL_STATES = 128
RESTART_WINDOW_NS = 120_000_000_000
REQUEST_WINDOW_NS = 30_000_000_000  # Presentation only. Process identity is not inferred from proximity.
OPERAND = re.compile(r"[A-Za-z0-9_./@+-]{1,350}")
ROLE = "audit-fragment-review"
MAX_SCOPES, MAX_REQUEST_KEYS, MAX_UNITS, MAX_ROOTS = 64, 128, 128, 8
MAX_DIRECT_REQUESTS = 256
AUDIT_EXPORT = re.compile(r"(?:audit(?:d)?|ausearch)(?:[_.-][A-Za-z0-9_.-]+)?|interpret(?:ed)?\.(?:log|txt)", re.IGNORECASE)
PASSWORD_DATABASE = {
    "/etc/shadow": "linux-passwords",
    "/etc/gshadow": "linux-groups",
    "/etc/security/opasswd": "password-history",
    "/etc/master.passwd": "bsd-passwords",
    "/etc/spwd.db": "bsd-passwords",
}


def _password_request(argv):
    """Recognize an explicit bulk read request, including named historical copies."""
    if not argv:
        return None
    wrapped = argv[0] in {"sudo", "/bin/sudo", "/usr/bin/sudo"}
    call = argv[1:] if wrapped else argv
    if not call or call[0] not in {"cat", "/bin/cat", "/usr/bin/cat"}:
        return None
    files = call[2:] if call[1:2] == ("--",) else call[1:]
    if not 2 <= len(files) <= 24:
        return None
    families = set()
    historical = False
    for path in files:
        original = path.removesuffix("~") if path.endswith("~") else path.removesuffix("-")
        if original not in PASSWORD_DATABASE:
            return None
        families.add(PASSWORD_DATABASE[original])
        historical |= original != path
    if len(families) < 2 or not (historical or len(families) >= 3 or "bsd-passwords" in families):
        return None
    return ("sudo cat" if wrapped else "cat"), tuple(files)


def _chmod_request(argv):
    if len(argv) != 3 or argv[0] not in {"chmod", "/usr/bin/chmod", "/bin/chmod"}:
        return None
    _, mode, target = argv
    if not OPERAND.fullmatch(target) or target.startswith("-") or ".." in target.split("/"):
        return None
    if re.fullmatch(r"[0-7]{3,4}", mode):
        # The prior inode mode is unknown. Report only the requested permissions.
        bits = int(mode, 8)
        risky = bool(bits & 0o002 or bits & 0o6000 and bits & 0o111)
    else:
        plus = re.fullmatch(r"(a|o|go|og)\+([rwx]{1,3})", mode)
        risky = plus and ("w" in plus[2] or "x" in plus[2])
    if risky:
        return ("mode-request", "chmod "+mode, target,
                "The program named this target for broad permissions or special execution bits. Its prior mode, successful modification and authorization are unverified.", 62)


def fragment_supports_tactic(root, peer, tactic):
    """Constrain a model citation to the particular control state change carried by its source records."""
    if (tactic != "TA0112" or root.review_role != ROLE or peer.review_role != "audit-fragment-source" or
            root.ident == peer.ident or root.review_group != peer.review_group or peer.ident not in root.witnesses or
            root.operation != "EXECVE" or peer.operation != "SERVICE_STOP" or
            root.audit_event == peer.audit_event or len(root.audit_event) != 7 or len(peer.audit_event) != 7 or
            root.audit_event[:4] != peer.audit_event[:4] or int(peer.audit_event[-1]) <= int(root.audit_event[-1])):
        return False
    start = audit_wall_seconds(root.audit_event) if root.timestamp is None else root.timestamp
    end = audit_wall_seconds(peer.audit_event) if peer.timestamp is None else peer.timestamp
    if start is None or end is None or not 0 <= end-start <= 5:
        return False
    program, unit = root.review_activity or root.activity
    return (program == "systemctl stop" and unit in CONTROL_SERVICES and
            (peer.review_activity or peer.activity) == ("systemd", unit))


@dataclass(slots=True)
class Piece:
    ident: str
    key: tuple
    kind: str
    family: str
    actor: str
    target: str
    note: str
    priority: int
    request_args: tuple = ()
    raw_signature: bytes = b""
    account_uid: str = ""

    @property
    def time_ns(self):
        return int(self.key[4]) * 1_000_000_000 + int(self.key[5])


@dataclass(slots=True)
class Sensor:
    commands: dict = field(default_factory=dict)
    same_transaction: dict = field(default_factory=dict)
    units: dict = field(default_factory=dict)
    control_states: dict = field(default_factory=dict)
    incomplete_controls: set = field(default_factory=set)
    first: int | None = None
    truncated: bool = False
    launch_fragments: int = 0
    rendered_rows: dict = field(default_factory=dict)
    launches: dict = field(default_factory=dict)
    rejected: bytearray = field(default_factory=bytearray)
    account_logins: dict = field(default_factory=dict)
    identity_changes: dict = field(default_factory=dict)
    incomplete_account_history: bool = False


def _ssh_observation(kind, body, local):
    outer, sep, inner = body.partition(" msg='")
    if not sep or not inner.endswith("'"):
        return
    actor, details = _fields(outer), _fields(inner[:-1])
    required = "PAM:authentication" if kind == "USER_AUTH" else "PAM:session_open"
    user, pid = details.get("acct", ""), actor.get("pid", "")
    account_uid = details.get("id", "")
    if (details.get("op") != required or details.get("res") != "success"
            or details.get("exe") not in {"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session"}
            or not ACCOUNT.fullmatch(user) or not re.fullmatch(r"[1-9][0-9]{0,8}", pid)
            or actor.get("uid") not in ({"root", "0"} if local else {"0"})
            or account_uid and (not re.fullmatch(r"[0-9]{1,10}", account_uid) or int(account_uid) >= 4294967295)):
        return
    try:
        address = ip_address(details.get("addr", ""))
    except ValueError:
        return
    if address.is_loopback or address.is_multicast or address.is_unspecified:
        return
    return user, pid, str(address), str(int(account_uid)) if account_uid else ""


def _unit(value):
    return value.removesuffix(".service") if UNIT.fullmatch(value) else ""


def _identity_boundaries(sensor, created, name):
    created_uid = sensor.identity_changes[created.key][2]
    # Unresolved changes, a recycled name, and known UID aliases interrupt the identity history.
    return [key for key, identity in sensor.identity_changes.items() if key != created.key and
            (not identity or not identity[1] or identity[1] == name or
             created_uid and identity[2] == created_uid)]


def _later_ssh_records(sensor, created, name):
    """Return observed same-name usage. A process title cannot establish the creator's identity."""
    if sensor.truncated or sensor.incomplete_account_history or not sensor.account_logins:
        return []
    after_serial = int(created.key[-1])
    changes = _identity_boundaries(sensor, created, name)
    next_serial = min((int(key[-1]) for key in changes if int(key[-1]) > after_serial), default=None)
    next_time = min((t for key in changes
                     if (t := int(key[4])*1_000_000_000 + int(key[5])) >= created.time_ns), default=None)
    logins = sorted((p for p in sensor.account_logins.values() if p and p.target == name
                     and 0 < p.time_ns - created.time_ns <= 900_000_000_000
                     and int(p.key[-1]) > after_serial
                     and (next_serial is None or int(p.key[-1]) < next_serial)
                     and (next_time is None or p.time_ns < next_time)),
                    key=lambda p: (p.time_ns, int(p.key[-1]), p.ident))
    uid = sensor.identity_changes[created.key][2]
    for i, row in enumerate(logins):
        if uid and row.account_uid and row.account_uid != uid:
            # An explicit different target UID supersedes a shared display name.
            # Also discard a preceding name-only auth in this same SSH exchange.
            logins = [p for p in logins[:i] if p.request_args != row.request_args or
                      row.time_ns - p.time_ns > 30_000_000_000]
            break
    if not logins:
        return []
    first = logins[0]
    if first.kind == "USER_AUTH":
        for peer in logins[1:]:
            if peer.time_ns - first.time_ns > 30_000_000_000:
                break
            if peer.request_args == first.request_args:
                if peer.kind == "USER_START" and int(peer.key[-1]) > int(first.key[-1]):
                    return [first, peer]
                break
    return [first]


def _argv(argv):
    if not argv or len(argv) < 2:
        return
    if argv[0] in {"sudo", "/bin/sudo", "/usr/bin/sudo"}:
        argv = argv[1:]
    if len(argv) < 2 or not OPERAND.fullmatch(argv[0]):
        return
    if mode := _chmod_request(argv):
        return mode
    tool, args = PurePosixPath(argv[0]).name, argv[1:]
    if tool in {"useradd", "adduser"} and argv[0] not in {tool, "/usr/sbin/" + tool, "/sbin/" + tool}:
        return
    if expanded := command_hint(tool, args):
        return expanded
    if tool == "systemctl" and len(args) == 2 and args[0] in {"start", "stop", "restart", "disable", "mask"}:
        name = _unit(args[1])
        if name:
            return "unit-" + args[0], tool, name, "Requested a service operation. Its outcome and initiating identity require separate evidence.", 67
    if tool == "shred":
        if OPERAND.fullmatch(args[-1]) and not args[-1].startswith("-") and any(
                a in {"-u", "--remove"} or re.fullmatch(r"-[fuvxz]*u[fuvxz]*", a) for a in args[:-1]):
            return "erase-request", tool, args[-1], "Arguments name an erasure and removal operand. No deletion result is recorded here.", 69
    if tool in {"cat", "head", "tail", "cp", "unshadow"}:
        path = _read_target(tool, argv)
        if _credential_store(path):
            return "protected-operand", tool, path, "The named operand is a protected credential store. File access and returned data are unverified.", 70
    if tool == "find":
        for idx, arg in enumerate(args[:-1]):
            if arg in {"-name", "-iname"} and args[idx+1] in {"id_rsa", "id_ecdsa", "id_ed25519", ".ssh", "*.key", "*.pfx"}:
                return "key-search", tool, args[idx+1], "The search expression names key material. Output and access to any key are unverified.", 66
    if tool in {"touch", "mkdir", "cp", "mv", "install"}:
        target = args[-1]
        if (OPERAND.fullmatch(target) and not target.startswith("-") and ".." not in target.split("/") and
                re.fullmatch(r"\.[\w-][\w.-]{1,100}", target.rsplit("/", 1)[-1])):
            return "dotpath-request", tool, target, "A file-changing program names a hidden operand. Its absolute location and filesystem outcome require independent evidence.", 61
    if not set(args).intersection({"--help", "--version", "-h"}):
        objects = [a for a in args if OPERAND.fullmatch(a) and ".." not in a.split("/") and
                   (_credential_store(a) or a in {"/etc/sudoers", "/etc/crontab"} or
                    a.startswith(("/etc/audit/", "/etc/pam.d/", "/etc/sudoers.d/", "/etc/systemd/system/")) or
                    re.fullmatch(r"(?:\./|(?:/[\w.-]+)+/)\.[\w-][\w.-]{1,100}", a))]
        if len(objects) == 1:
            return "named-object", tool, objects[0], "The program named this object. Its requested operation, access, and effect are unverified.", 55


def _service_state(body, local=False):
    outer, sep, inner = body.partition(" msg='")
    if not sep or not inner.endswith("'"):
        return "", ""
    actor, details = _fields(outer), _fields(inner[:-1])
    if (actor.get("pid") == "1" and (actor.get("uid") == "0" or local and actor.get("uid") == "root") and
            details.get("res") in {"success", "failed"} and
            details.get("comm") == "systemd" and details.get("exe") in {"/lib/systemd/systemd", "/usr/lib/systemd/systemd"}):
        return _unit(details.get("unit", "")), details["res"]
    return "", ""


def _service(body, local=False):
    unit, outcome = _service_state(body, local)
    return unit if outcome == "success" else ""


def _short_restart(stop, records):
    return any(record.family == "unit-start" and int(record.key[-1]) > int(stop.key[-1])
               and 0 <= record.time_ns - stop.time_ns <= RESTART_WINDOW_NS for record in records)


def _request_windows(series):
    windows = []
    for pieces in series.values():
        window = []
        for piece in sorted(pieces, key=lambda p: (p.time_ns, int(p.key[-1]), p.ident)):
            if not window or piece.time_ns - window[0].time_ns > REQUEST_WINDOW_NS:
                window = []
                windows.append(window)
            window.append(piece)
    return windows


def _nearest_creation_request(requests, created, sensor):
    key = created.key
    serial = int(key[-1])
    uid = sensor.identity_changes[key][2]
    args = requests[0].request_args
    explicit = [args[i + 1] for i in range(len(args) - 1) if args[i] in {"-u", "--uid"}]
    if explicit and (len(explicit) != 1 or not re.fullmatch(r"[0-9]{1,10}", explicit[0]) or
                     uid and int(explicit[0]) != int(uid)):
        return None
    changes = _identity_boundaries(sensor, created, requests[0].target)
    for request in sorted(requests, key=lambda p: (-p.time_ns, -p.priority, p.ident)):
        if not (0 <= created.time_ns - request.time_ns <= 5_000_000_000 and int(request.key[-1]) < serial):
            continue
        if not any(int(request.key[-1]) < int(change[-1]) < serial or
                   request.time_ns < int(change[4])*1_000_000_000 + int(change[5]) < created.time_ns
                   for change in changes):
            return request
    return None


def _kernel(body):
    # x86-64 native syscall numbers from arch/x86/entry/syscalls/syscall_64.tbl.
    fields = _fields(body)
    if (fields.get("arch") != "c000003e" or fields.get("syscall") not in {"175", "176", "313"} or
            fields.get("success") != "yes" or fields.get("exit") != "0" or fields.get("euid") != "0" or
            not re.fullmatch(r"pts/?[0-9]{1,6}|tty[0-9]{1,6}", fields.get("tty", "")) or
            not re.fullmatch(r"[0-9]{1,10}", fields.get("auid", "")) or
            not 0 < int(fields["auid"]) < 4294967295 or not OPERAND.fullmatch(fields.get("exe",""))):
        return
    operation = "removed" if fields["syscall"] == "176" else "loaded"
    return "kernel-module", fields["exe"], "kernel module", f"The privileged syscall {operation} a kernel module. The module's identity and authorization are unverified.", 69


class AuditFragmentCollector:
    def __init__(self, review_context=True):
        self.review = review_context
        self.scopes = {}

    def feed(self, ident, event, record):
        raw = record.get("raw_text")
        if event.source not in {"text", "syslog"} or not isinstance(raw, str) or len(raw) > 16384:
            return
        if not self.review and "type=EXECVE " not in raw and "type=PROCTITLE " not in raw:
            return
        if "type=SYSCALL " in raw and not any(n in raw for n in ("syscall=175 ", "syscall=176 ", "syscall=313 ")):
            return
        header = _native_audit_header(event, record, HEADER)
        local = False
        if not header:
            if not re.search(r"msg=audit\([0-9]{1,4}[-/.][0-9]{1,2}[-/.]", raw):
                return
            header = interpreted_header(event, record)
            if not header or header[1] not in {"EXECVE","PROCTITLE","ADD_USER","DEL_USER","USER_MGMT",
                                               "USER_AUTH","USER_START","SERVICE_START","SERVICE_STOP"}:
                return
            local = True
        key, kind, body = header
        scope = key[:4]
        if scope not in self.scopes:
            if len(self.scopes) >= MAX_SCOPES:
                return
            self.scopes[scope] = Sensor()
        sensor = self.scopes[scope]
        argv = ()
        if kind in {"EXECVE","PROCTITLE"}:
            # Absent credential path markers, offline mode only records the
            # transaction key so that a contradictory later alias cannot pass.
            if self.review or "/etc/" in body or "2f6574632f" in body.lower():
                argv = interpreted_argv(kind,body) if local else NativeAuditCollector._part(kind, body)
            candidate = _password_request(argv)
            if candidate:
                if local and event.source != "syslog" and not AUDIT_EXPORT.fullmatch(key[2][1].rsplit("/",1)[-1]):
                    candidate = None
                if not local:
                    fields = _fields(body)
                    if not fields or kind == "PROCTITLE" and set(fields) != {"proctitle"}:
                        candidate = None
            self._index_launch(sensor, key, kind, ident, candidate)
        if not self.review:
            return
        if kind in {"ADD_USER", "DEL_USER", "USER_MGMT"}:
            identity = account_change_identity(kind, body)
            observed = (kind, *identity[:2]) if identity else None
            if key in sensor.identity_changes:
                if sensor.identity_changes[key] != observed:
                    sensor.identity_changes[key] = None
            elif len(sensor.identity_changes) >= MAX_REQUEST_KEYS:
                sensor.incomplete_account_history = True
            else:
                sensor.identity_changes[key] = observed
            if kind == "DEL_USER":
                return
        if kind in {"USER_AUTH", "USER_START"}:
            login = _ssh_observation(kind, body, local)
            if key in sensor.account_logins:
                old = sensor.account_logins[key]
                if old and login and old.kind == kind and old.raw_signature == blake2s(body.encode(), digest_size=12).digest():
                    if ident < old.ident:
                        sensor.account_logins[key] = replace(old, ident=ident)
                else:
                    sensor.account_logins[key] = None
            elif len(sensor.account_logins) >= MAX_REQUEST_KEYS:
                sensor.incomplete_account_history = True
            elif login:
                user, pid, remote, account_uid = login
                fact = "SSH authentication succeeded" if kind == "USER_AUTH" else "PAM opened an SSH session"
                sensor.account_logins[key] = Piece(ident, key, kind, "account-use", "sshd", user,
                                                   f"{fact} for {user} from {remote}.", 66, (pid, remote),
                                                   blake2s(body.encode(), digest_size=12).digest(), account_uid)
            else:
                sensor.account_logins[key] = None
            return
        service_state = _service_state(body, local) if kind.startswith("SERVICE_") else None
        if service_state and service_state[0] in MONITORED_SERVICES:
            unit, outcome = service_state
            if local and event.source != "syslog" and not AUDIT_EXPORT.fullmatch(key[2][1].rsplit("/",1)[-1]):
                return
            states = sensor.control_states.setdefault(unit, {})
            if unit in sensor.incomplete_controls:
                return
            if key in states:
                old = states[key]
                if outcome != "success" or old is None or kind != old.kind:
                    states[key] = None
                elif ident < old.ident:
                    states[key] = replace(old, ident=ident)
                return
            if len(states) >= MAX_CONTROL_STATES:
                sensor.incomplete_controls.add(unit)
                states.clear()
                return
            if outcome != "success":
                states[key] = None
                return
            direction = "start" if kind == "SERVICE_START" else "stop"
            piece = Piece(ident, key, kind, "unit-"+direction, "systemd", unit,
                          f"PID 1 reported service {direction} success. Requester and workload are unobserved.", 62)
            states[key] = piece
            if sensor.first is None or piece.time_ns < sensor.first:
                sensor.first = piece.time_ns
            return
        if local:
            # Search exports can repeat one line for each matching audit query.
            # Retain one indexed source row. Conflicting records never supply a second witness.
            slot = (key,kind)
            signature = blake2s(body.encode(),digest_size=12).digest()
            if slot in sensor.rendered_rows:
                if sensor.rendered_rows[slot] != signature:
                    sensor.commands[key] = False
                    sensor.same_transaction.pop(key, None)
                    for values in sensor.units.values():
                        values[:] = [v for v in values if v.key!=key]
                else:
                    # Identical re-exports carry one physical event. Choose its indexed
                    # representative consistently even if a caller walks files in reverse.
                    for table in (sensor.commands, sensor.same_transaction):
                        old = table.get(key)
                        if old and old.kind == kind and ident < old.ident:
                            table[key] = replace(old, ident=ident)
                return
            if len(sensor.rendered_rows)>=MAX_REQUEST_KEYS*4:
                sensor.truncated=True
                return
            sensor.rendered_rows[slot]=signature
        if service_state is not None:
            unit, outcome = service_state
            if not unit or outcome != "success":
                return
            if unit not in sensor.units and len(sensor.units) >= MAX_UNITS:
                sensor.truncated = True
                return
            events = sensor.units.setdefault(unit, [])
            direction = "start" if kind == "SERVICE_START" else "stop"
            piece = Piece(ident, key, kind, "unit-"+direction, "systemd", unit,
                          f"PID 1 reported service {direction} success. The service configuration, requester and workload are unobserved.", 62)
            if len(events) < 3:
                events.append(piece)
            if sensor.first is None or piece.time_ns < sensor.first:
                sensor.first = piece.time_ns
            return
        if kind in {"EXECVE", "PROCTITLE"}:
            sensor.launch_fragments += 1
            plan = _argv(argv) if argv else None
            if plan:
                family, actor, target, note, priority = plan
                if argv[0] in {"sudo", "/bin/sudo", "/usr/bin/sudo"}:
                    actor = "sudo " + actor
                    priority -= 2
                if kind == "PROCTITLE":
                    note = "Observed process title only. " + note
                    priority -= 1
                plan = family, actor, target, note, priority
        elif kind == "SYSCALL":
            plan = _kernel(body)
        else:
            result = None if local else _outcome(kind, body)
            if result:
                _, _, exe, op, user, uid, group = result
                detail = "account " + (user or "uid " + uid) + (" group " + group if group else "")
                plan = ("account-change", exe, detail, "Successful privileged account management during a recorded login. Authorization is unknown.", 67)
            else:
                plan = reported_account(kind,body)
        old = sensor.commands.get(key)
        if old is False:
            return
        if old is not None and old.kind == kind:
            sensor.commands[key] = False
            return
        if not plan:
            if old is not None and kind == "EXECVE":
                sensor.commands[key] = False
            return
        if plan[0] == "named-object" and sensor.launch_fragments > 8:
            return
        piece = Piece(ident, key, kind, *plan)
        if piece.family in {"attribute-request", "account-request", "file-split-request"}:
            call = argv[1:] if argv[0] in {"sudo", "/bin/sudo", "/usr/bin/sudo"} else argv
            piece.request_args = tuple(call[1:])
        if old is not None and {kind, old.kind} == {"EXECVE", "PROCTITLE"}:
            primary, title = (piece, old) if kind == "EXECVE" else (old, piece)
            if title.family == primary.family and title.request_args and title.request_args != primary.request_args:
                sensor.commands[key] = False
                sensor.same_transaction.pop(key, None)
                return
            if (title.actor, title.target, title.family) == (primary.actor, primary.target, primary.family):
                sensor.same_transaction[key] = title
            sensor.commands[key] = primary
            return
        if len(sensor.commands) < MAX_REQUEST_KEYS or key in sensor.commands:
            sensor.commands[key] = piece
        else:
            sensor.truncated = True

    @staticmethod
    def _index_launch(sensor, key, kind, ident, request):
        # A small per-scope rejection filter handles a conflicting alias arriving
        # before a candidate. Hash collisions can only suppress a request. A busy
        # host's first ordinary executions never consume all its candidate slots.
        index = sensor.launches
        digest = blake2s((":".join(key[4:])).encode("ascii"), digest_size=8).digest()
        a = int.from_bytes(digest[:4],"little") & 0xfffff
        b = int.from_bytes(digest[4:],"little") & 0xfffff
        old = index.get(key)
        if not request or old and old[0] != request:
            if not sensor.rejected:
                sensor.rejected = bytearray(131072)
            for bit in (a,b):
                sensor.rejected[bit >> 3] |= 1 << (bit & 7)
            index.pop(key, None)
            return
        if sensor.rejected and all(sensor.rejected[bit >> 3] & (1 << (bit & 7)) for bit in (a,b)):
            return
        if not old and len(index) < MAX_DIRECT_REQUESTS:
            index[key] = (request, kind, ident)
        elif old and (kind == "EXECVE" and old[1] != kind or kind == old[1] and ident < old[2]):
            index[key] = (request, kind, ident)

    def _leads(self, sensor):
        commands = [p for p in sensor.commands.values() if p and (p.family != "named-object" or sensor.launch_fragments <= 8)]
        units = sensor.units | {unit:[state for state in states.values() if state is not None]
                                for unit, states in sensor.control_states.items()}
        claimed = set()
        series = defaultdict(list)
        account_results = defaultdict(list)
        for p in commands:
            if p.request_args:
                series[p.family, p.target, p.request_args].append(p)
            elif p.family == "account-change" and p.kind == "ADD_USER":
                identity = sensor.identity_changes.get(p.key)
                if identity and identity[1]:
                    account_results[identity[1]].append(p)
        windows = _request_windows(series)
        candidates, owners = defaultdict(list), defaultdict(set)
        if not sensor.truncated and not sensor.incomplete_account_history:
            for index, group in enumerate(windows):
                if group[0].family != "account-request":
                    continue
                for result in account_results.get(group[0].target, ()):
                    request = _nearest_creation_request(group, result, sensor)
                    if request:
                        candidates[index].append((result, request))
                        owners[result.key].add(index)
        for index, ordered in enumerate(windows):
            matches = candidates.get(index, ())
            created = None
            if len(matches) == 1 and len(owners[matches[0][0].key]) == 1:
                created, anchor = matches[0]
            else:
                anchor = min(ordered, key=lambda p: (-p.priority, p.time_ns, p.ident))
            peers = []
            if anchor.key in sensor.same_transaction:
                peers.append(sensor.same_transaction[anchor.key])
            # Different syscalls can repeat a single process title. Show the first
            # and last source rows of each representation without manufacturing links.
            by_representation = defaultdict(list)
            for p in ordered:
                by_representation[p.kind, p.actor].append(p)
            for group_rows in by_representation.values():
                for p in (group_rows[0], group_rows[-1]):
                    if p.key != anchor.key and p not in peers:
                        peers.append(p)
            if len(ordered) > 1:
                span = (ordered[-1].time_ns - ordered[0].time_ns) / 1e9
                count = f"{len(ordered)} observed audit events in {span:.3f}s. "
                if any(p.kind == "PROCTITLE" for p in ordered):
                    count += "Titles can recur for one process. "
                anchor = replace(anchor, note=count + anchor.note)
            if created:
                # A matching account name supplies search context only; creator identity remains unknown.
                peers.append(created)
                peers.extend(_later_ssh_records(sensor, created, anchor.target))
                anchor = replace(anchor, note="A separate ADD_USER reports success for this name. "
                                 "Actor linkage and authorization unknown. " +
                                 anchor.note.replace("No successful account creation established.", "").strip())
            yield anchor, peers, ()
        for p in commands:
            if p.request_args:
                continue
            matches = []
            if not sensor.truncated and p.actor == "systemctl" and p.kind == "EXECVE" and p.family in {"unit-start", "unit-stop"}:
                events = units.get(p.target, ())
                if len(events) < 3:
                    matches = [e for e in events if e.family == p.family and
                               e.key != p.key and 0 <= e.time_ns-p.time_ns <= 5_000_000_000 and
                               int(e.key[-1]) > int(p.key[-1]) and
                               not (e.family == "unit-stop" and e.target in MONITORED_SERVICES
                                    and _short_restart(e,events))]
                if len(matches) == 1 and sum(
                    x.family == p.family and x.target == p.target and x.kind == "EXECVE" and
                    0 <= matches[0].time_ns-x.time_ns <= 5_000_000_000 for x in commands
                ) == 1:
                    claimed.add(matches[0].key)
                    yield p, matches, (matches[0].ident,)
                    continue
            context = [sensor.same_transaction[p.key]] if p.key in sensor.same_transaction else []
            # An exact operand repeating in another audit event is searchable context. It
            # cannot independently establish identity, malicious intent or a filesystem effect.
            near = [x for x in commands if x.key != p.key and x.actor.removeprefix("sudo ") == p.actor.removeprefix("sudo ")
                    and (x.family, x.target) == (p.family, p.target) and abs(x.time_ns - p.time_ns) <= 3_000_000_000]
            if near:
                context.append(min(near, key=lambda x: (abs(x.time_ns-p.time_ns), x.ident)))
            yield p, context, ()
        for unit, events in units.items():
            if unit in MONITORED_SERVICES:
                if unit in sensor.incomplete_controls:
                    continue
                restarts = [p for p in commands if p.kind == "EXECVE" and p.family == "unit-restart"
                            and p.actor == "systemctl" and p.target == unit]
                stops = sorted((p for p in events if p.family == "unit-stop" and p.key not in claimed
                                and not _short_restart(p,events)
                                and not any(0 <= p.time_ns-r.time_ns <= 5_000_000_000
                                            and int(p.key[-1])>int(r.key[-1]) for r in restarts)),
                               key=lambda p: (p.time_ns, int(p.key[-1]), p.ident))
                if stops:
                    samples = stops if len(stops) <= 8 else [stops[i*(len(stops)-1)//7] for i in range(8)]
                    anchor = replace(samples[0], priority=66, note=(
                        f"PID 1 reported {len(stops)} distinct successful stop event(s) for {unit}. "
                        "Recovery, outage duration, requester and intent are unverified."))
                    yield anchor, samples[1:], ()
                continue
            if any(p.key in claimed for p in events):
                continue
            if len(events) == 1 and events[0].family == "unit-stop" and (
                    len(units) == 1 and not commands):
                yield events[0], (), ()
            if len(events) != 2:
                continue
            start, stop = sorted(events, key=lambda s: (s.time_ns, int(s.key[-1])))
            if (start.family == "unit-start" and stop.family == "unit-stop" and int(stop.key[-1]) > int(start.key[-1])
                    and stop.time_ns-start.time_ns <= 1_000_000_000 and
                    start.time_ns-sensor.first >= 86_400_000_000_000 and
                    sum(len(v) >= 3 for v in units.values()) >= 3):
                yield start, [stop], ()

    def apply(self, rows):
        from .detection import Observation

        # A scoped transaction supplies one physical citation for its read request.
        # It does not establish that any requested file was read.
        indexed = {r.ident: r for r in rows}
        for sensor in self.scopes.values():
            for key, observation in sensor.launches.items():
                if not observation:
                    continue
                (program, files), kind, ident = observation
                note = ("Recorded "+kind+" requests reading multiple protected password databases"
                        " or their historical copies. File existence, access, returned data and authorization are unverified.")
                if ident not in indexed:
                    stamp = None if audit_wall_seconds(key) is not None else int(key[4])+int(key[5])/1e9
                    row = Observation(ident, stamp, "text", key[1].split(".",1)[0], "audit",
                                      (program, " ".join(files)), (), (), [], operation=kind, audit_event=key,
                                      host_identity=key[1], review_note=note)
                    rows.append(row)
                    indexed[ident] = row
                row = indexed[ident]
                row.review_only = False
                row.signals.append(("TA0006", 96, "audit-password-database-request"))
        if not self.review:
            return

        existing = {r.ident for r in rows}
        claimed = {r.audit_event for r in rows if r.audit_event and
                   (r.review_group or r.signals or r.review_signals or r.corroborated_signals)}
        leads = [item for sensor in self.scopes.values() for item in self._leads(sensor)]
        def has_creation(item):
            return item[0].family == "account-request" and any(p.kind == "ADD_USER" for p in item[1])

        leads.sort(key=lambda item: (not item[2], not has_creation(item), -item[0].priority, item[0].time_ns, item[0].ident))
        # The first window of each request family gets a chance before repeated windows
        # use the bounded review budget. Within a window recurring titles remain context.
        first, repeats, families = [], [], set()
        for item in leads:
            p = item[0]
            family = (p.key[:4], p.family, p.target, p.request_args)
            (repeats if p.request_args and family in families and not has_creation(item) else first).append(item)
            families.add(family)
        seen = set()
        for anchor, peers, permitted in first + repeats:
            if len(seen) >= MAX_ROOTS:
                break
            scope = anchor.key[:4]
            signature = scope, anchor.family, anchor.target, anchor.request_args, anchor.key if anchor.request_args else ()
            if signature in seen or anchor.key in claimed or anchor.ident in existing:
                continue
            if anchor.family == "account-request" and any(p.kind == "ADD_USER" and
                    (p.key in claimed or p.ident in existing) for p in peers):
                continue
            peers = [p for p in peers if p.key not in claimed and p.ident not in existing]
            if permitted and not set(permitted) <= {p.ident for p in peers}:
                continue
            seen.add(signature)
            # Other singleton units on this same sensor are visible as context, never as corroborating links.
            group = (ROLE, *scope, "unit-lifecycle" if anchor.kind == "SERVICE_START" and peers else anchor.ident)
            for p in (anchor,*peers):
                is_root = p is anchor
                activity = (("systemctl " + p.family.removeprefix("unit-") if p.actor == "systemctl" else p.actor),
                            p.target)
                stamp = p.time_ns / 1e9 if audit_wall_seconds(p.key) is None else None
                rows.append(Observation(p.ident, stamp, "text", scope[1].split(".",1)[0], "audit",
                            activity, (), (), [], operation=p.kind, review_only=True,
                            host_identity=scope[1], audit_event=p.key, review_group=group,
                            review_role=ROLE if is_root else "audit-fragment-source", review_note=p.note,
                            review_activity=activity,
                            review_signals=[("",p.priority,ROLE)] if is_root else [],
                            witnesses=permitted if is_root else ()))
                existing.add(p.ident)
                claimed.add(p.key)

"""Attribute endpoint operations to authenticated SSH sessions using native evidence."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


ACCEPT = re.compile(r"Accepted publickey for ([\w.@-]+) from ([\da-fA-F:.]+) port ([0-9]{1,5}) "
                    r"ssh2: [\w@.-]+ SHA256:([A-Za-z0-9+/]{43}={0,1})$")
SESSION = re.compile(r"(?:New session|Started Session) ([1-9]\d{0,9}) of user ([\w.@-]+)\.$")
HEADER = re.compile(r"^(?:<\d+>1 )?\d{4}-\d\d-\d\d[Tt][^ ]+ ([\w.:-]+) (.+)$")
PROGRAM = re.compile(r"^(sshd(?:-session)?|systemd(?:-logind)?)(?:\[\d+\]:|:| [\d-]+ - -) (.+)$")
PYTHON = re.compile(r"python(?:[23](?:\.\d+)?)?$")
DOCUMENT = re.compile(r"^/(?:root|home/[^/]+|srv/[^/]+)/[^\x00]+\.(?i:xlsx?|csv|ods|kdbx|pfx|p12|sql)$")
DB = re.compile(r"/(?:samba|samba4)/(?:private/)?(?:sam\.ldb|passdb\.tdb|secrets\.tdb)$")
HASH_MODULE = re.compile(r"^/usr/lib(?:64)?/(?:[\w.-]+/)*ldb/(?:[\w.-]+/)*samba/password_hash\.so$")
SYSTEM_BIN = re.compile(r"^/(?:usr/)?s?bin/([^/]+)$")
SAFE_ARGV = re.compile(r"[A-Za-z0-9_./=+ -]{1,1000}")
SECRET_FILE = re.compile(r"^(?:/etc/(?:g?shadow)|/(?:home/[^/]+|root)/\."
                         r"(?:ssh/id_(?:rsa|ecdsa|ed25519)|aws/credentials|kube/config))$")


@dataclass(frozen=True, slots=True)
class LinuxOperation:
    role: str
    host: str
    user: str
    session: str = ""
    pid: str = ""
    ppid: str = ""
    boot: str = ""
    peer: str = ""
    key: str = ""


def _address(value: str) -> str:
    try:
        ip = ip_address(value)
    except ValueError:
        return ""
    return "" if ip.is_loopback or ip.is_multicast or ip.is_unspecified else str(ip)


def _syslog_fact(event: Event, raw: dict) -> LinuxOperation | None:
    # Preserve the case of the fingerprint, an opaque base64 identifier.
    line = raw.get("raw_text")
    if (not isinstance(line, str) or len(line) > 2048 or
            not any(token in line for token in ("Accepted publickey ", "New session ", "Started Session ")) or
            not (header := HEADER.fullmatch(line.rstrip()))):
        return None
    host, message = header.groups()
    program = ""
    if prefix := PROGRAM.fullmatch(message):
        program, message = prefix.groups()
    if (not program or program.startswith("sshd")) and (auth := ACCEPT.fullmatch(message)):
        user, peer, port, key = auth.groups()
        if 0 < int(port) <= 65535 and (ip := _address(peer)):
            return LinuxOperation("accepted", host.casefold(), user, peer=ip, key=key)
    if (not program or program.startswith("systemd")) and (started := SESSION.fullmatch(message)):
        session, user = started.groups()
        return LinuxOperation("session", host.casefold(), user, session)
    return None


def _original(record: dict, *names: str) -> str:
    properties = record.get("properties")
    for source in (record, properties if isinstance(properties, dict) else {}):
        for name in names:
            value = source.get(name)
            if isinstance(value, str) and value:
                return value
    return ""


def _arguments(event: Event, record: dict, tool: str) -> list[str]:
    command = _original(record, "command_line", "commandline", "processcommandline", "command")
    if command.casefold() == event.command and SAFE_ARGV.fullmatch(command):
        argv = command.split()
        if argv and argv[0] in {tool, event.image}:
            return argv[1:]
    return []


def _hash_request(argv: list[str]) -> bool:
    # The explicit hash request indicates intent. An accepted syscall does not
    # establish that the CLI accepted the option or returned any credential.
    if not argv or len(argv) > 5 or any(arg in {"--help", "--usage", "-?"} for arg in argv):
        return False
    flags = set()
    for arg in argv:
        if arg in {"--list", "--verbose", "--smbpasswd-style", "--pwd-nt-hash"}:
            flags.add(arg)
        elif re.fullmatch(r"-[Lvw]{1,3}", arg):
            flags.update({"L": "--list", "v": "--verbose", "w": "--smbpasswd-style"}[c] for c in arg[1:])
        else:
            return False
    return "--list" in flags and bool(flags & {"--smbpasswd-style", "--pwd-nt-hash"})


def linux_operation_fact(event: Event, record: dict, review_context: bool = False) -> LinuxOperation | None:
    if event.timestamp is None:
        return None
    if event.source == "syslog":
        return _syslog_fact(event, record)
    if event.source != "ecar" or not event.pid or not event.user:
        return None
    image = SYSTEM_BIN.fullmatch(event.image)
    if not image:
        return None
    tool = image[1]
    python = bool(PYTHON.fullmatch(tool))
    if ((not python and tool not in {"sshd", "scp", "cp", "samba-tool", "pdbedit"}) or
            event.image != _original(record, "image_path", "image", "executable", "exe")):
        return None
    host = (event.fields.get("hostname") or event.fields.get("host_name") or event.host).rstrip(".")
    session = event.fields.get("session_id", "")
    if not host:
        return None
    if not session.isascii() or not session.isdecimal() or len(session) > 10 or int(session) in {0, 4294967295}:
        session = ""
    user = _original(record, "principal", "user", "user_name", "username")
    if not user or user.casefold() != event.user:
        return None
    boot = event.fields.get("boot_id", "")
    identity = host, user, session, event.pid, event.ppid, boot
    fields = event.fields
    success = fields.get("outcome") == "success" or fields.get("result") == "success"
    if fields.get("outcome") in {"failure", "failed"} or fields.get("result") in {"failure", "failed"}:
        return None
    if session and tool == "sshd" and event.object_type == "user_session" and event.action == "start" and success:
        if peer := _address(event.src_ip):
            return LinuxOperation("remote", *identity, peer=peer)
    reading = (event.object_type == "file" and (event.action == "read" or (
        event.action == "open" and success and fields.get("file_access_mode") in {"read-only", "read-write"})))
    target = _original(record, "file_path", "targetfilename", "filename", "path") if reading else ""
    if target and (target.casefold() != event.target or "/../" in target):
        return None
    if tool == "pdbedit" and _hash_request(_arguments(event, record, tool)):
        if (event.object_type == "process" and event.action in {"create", "start"}) or (
                reading and (DB.search(target) or HASH_MODULE.fullmatch(target))):
            return LinuxOperation("credential", *identity, peer=target, key=event.command)
        if reading and session and target in {"/etc/passwd", "/etc/shadow", "/etc/gshadow"}:
            return LinuxOperation("account-source", *identity, peer=target, key=event.command)
    if tool == "cp" and reading and SECRET_FILE.fullmatch(target):
        args = _arguments(event, record, tool)
        if (len(args) == 2 and args[0] == target and args[1].startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
                and "/../" not in args[1]):
            return LinuxOperation("credential-copy", *identity)
    if not session:
        return None
    if tool == "scp" and reading and DOCUMENT.fullmatch(target):
        return LinuxOperation("transfer-read", *identity, key=target)
    if success and fields.get("syscall") in {"clone", "fork", "vfork"} and (
            python or tool == "samba-tool" or review_context and tool == "sshd"):
        child = fields.get("audit_exit", "")
        if len(child) <= 10 and child.isascii() and child.isdecimal() and 4 < int(child) < 2**31 and child != event.pid:
            return LinuxOperation("ssh-fork" if tool == "sshd" else "fork", *identity, key=child)
    if python or tool == "samba-tool":
        if reading and DB.search(target):
            return LinuxOperation("account-db", *identity)
        if "samba-tool" in event.command and " list" in event.command:
            argv = _arguments(event, record, tool)
            if python:
                if not argv or argv[0] not in {"/usr/bin/samba-tool", "/usr/sbin/samba-tool"}:
                    return None
                argv = argv[1:]
            if argv in (["user", "list"], ["group", "list"], ["computer", "list"]):
                return LinuxOperation("enumeration", *identity)
    return None


def _stamp(entry) -> float:
    return entry[0].timestamp


def _near(entries: list, moment: float, radius: float) -> list:
    lower = bisect_left(entries, moment - radius, key=_stamp)
    upper = bisect_right(entries, moment + radius, key=_stamp)
    return entries[lower:upper] if upper - lower <= 16 else []


def _discovery(operations: list) -> list:
    database, forks = defaultdict(list), defaultdict(list)
    for row, fact in operations:
        if fact.role == "account-db":
            database[fact.pid].append((row, fact))
        elif fact.role == "fork":
            forks[fact.pid, fact.key].append((row, fact))
    for command, fact in operations:
        if fact.role != "enumeration":
            continue
        same = _near(database[fact.pid], command.timestamp, 5)
        if len(same) == 1:
            return [same[0][0], command]
        parent = _near(database[fact.ppid], command.timestamp, 5)
        birth = _near(forks[fact.ppid, fact.pid], command.timestamp - 1, 1)
        if len(parent) == 1 and len(birth) == 1:
            return [parent[0][0], birth[0][0], command]
    return []


def _audit_session(operations: list, review_context: bool) -> None:
    if len({fact.boot for _, fact in operations}) > 1:
        return
    accounts, births, sessions = defaultdict(list), defaultdict(list), defaultdict(list)
    for row, fact in operations:
        if fact.role == "credential" and fact.peer:
            accounts[fact.pid, fact.ppid, fact.key].append((row, fact))
        elif fact.role == "ssh-fork":
            births[fact.pid, fact.key].append((row, fact))
        elif fact.role == "remote":
            sessions[fact.pid].append((row, fact))
    for row, fact in operations:
        if fact.role != "account-source":
            continue
        # NSS can resolve accounts during routine work. Require an independent
        # credential operation in the same invocation before attributing the read.
        anchors = _near(accounts[fact.pid, fact.ppid, fact.key], row.timestamp - 1.5, 1.5)
        if not anchors:
            continue
        tactic = "TA0007" if fact.peer == "/etc/passwd" else "TA0006"
        row.corroborated_signals.append((tactic, 81, "account-source-opened-during-hash-listing"))
    if not review_context or not births:
        return
    discovery = _discovery(operations)
    by_id = {row.ident: fact for row, fact in operations}
    candidates = [(row, fact, "TA0009", []) for row, fact in operations if fact.role == "transfer-read"]
    if discovery:
        database = discovery[0]
        candidates.append((database, by_id[database.ident], "TA0007", discovery[1:]))
    for row, fact, tactic, related in candidates:
        birth = _near(births[fact.ppid, fact.pid], row.timestamp - 4, 4)
        if len(birth) != 1:
            continue
        parent = birth[0][0]
        remote = _near(sessions[fact.ppid], parent.timestamp - 5, 5)
        if len(remote) > 1:
            continue
        witnesses = [parent, *related]
        if remote:
            witnesses.append(remote[0][0])
        if row.review_group or any(w.review_group for w in witnesses):
            continue
        row.review_group = ("native-ssh-operation", fact.host, fact.user, fact.session, row.ident)
        row.review_role = "remote-file-read" if tactic == "TA0009" else "directory-account-enumeration"
        row.review_signals.append((tactic, 71, row.review_role))
        row.review_note = ("Transfer process opened a document after an observed sshd fork. "
                           "Transfer completion and authorization are unknown." if tactic == "TA0009" else
                           "Directory tool read its account store; a related command requests enumeration. "
                           "Check independent incident evidence, as administration is plausible.")
        row.witnesses = tuple(w.ident for w in witnesses)
        for witness in witnesses:
            witness.review_group = row.review_group
            witness.review_role = by_id[witness.ident].role
            witness.review_note = ("The SSH service returned the child's PID in a successful fork."
                                   if witness is parent else "Matched native evidence in the same host and login session.")
            witness.witnesses = (row.ident,)


def refine_linux_operations(records: list[tuple[Observation, LinuxOperation]], review_context: bool = False) -> None:
    if not review_context and not any(fact.role in {"credential", "credential-copy"} for _, fact in records):
        return
    accepted, started = defaultdict(list), defaultdict(list)
    grouped, hosts = defaultdict(list), defaultdict(set)
    for row, fact in sorted(records, key=lambda item: (_stamp(item), item[0].ident)):
        if fact.role == "accepted":
            accepted[fact.host, fact.user].append((row, fact))
        elif fact.role == "session":
            started[fact.user, fact.session].append((row, fact))
        else:
            if fact.session:
                grouped[fact.host, fact.user, fact.session].append((row, fact))
            if fact.role == "credential":
                row.corroborated_signals.append(("TA0006", 83, "samba-hash-access-request"))
            elif fact.role == "credential-copy":
                row.corroborated_signals.append(("TA0006", 86, "credential-source-opened-for-staging"))
    for operations in grouped.values():
        _audit_session(operations, review_context)
    if not accepted or not started:
        return

    # An alias is established by independent observations of the same logon
    # number, user, remote address, and time. Conflicting aliases fail closed.
    for (host, user, session), entries in grouped.items():
        for row, endpoint in entries:
            if endpoint.role != "remote":
                continue
            for marker, other in _near(started[user, session], row.timestamp, 2):
                matches = _near(accepted[other.host, user], marker.timestamp, 1)
                if len(matches) == 1 and matches[0][1].peer == endpoint.peer:
                    hosts[host].add(other.host)
    reverse = defaultdict(set)
    for host, observed in hosts.items():
        for other in observed:
            reverse[other].add(host)

    sessions = defaultdict(list)
    for (host, user, session), entries in grouped.items():
        if len(hosts[host]) != 1:
            continue
        other = next(iter(hosts[host]))
        if len(reverse[other]) != 1:
            continue
        markers = [entry for entry in started[user, session] if entry[1].host == other]
        if not markers or markers[-1][0].timestamp - markers[0][0].timestamp > 1:
            continue
        marker = markers[0][0]
        matches = _near(accepted[other, user], marker.timestamp, 1)
        if len(matches) != 1:
            continue
        login, auth = matches[0]
        # Bound to operations observed directly after login. A later reuse of
        # the same session number cannot revive an old login identity.
        operations = [entry for entry in entries if -0.05 <= _stamp(entry) - login.timestamp <= 120]
        sessions[host, user, auth.peer, auth.key].append((login, operations))

    for authenticated in sessions.values():
        credentials = sorted(login.timestamp for login, operations in authenticated
                             if any(f.role in {"credential", "credential-copy"} for _, f in operations))
        for login, operations in authenticated:
            moment = login.timestamp
            earlier = bisect_left(credentials, moment) - bisect_left(credentials, moment - 600)
            later = bisect_right(credentials, moment + 600) - bisect_right(credentials, moment)
            if not (earlier or later):
                continue
            for row in _discovery(operations):
                row.corroborated_signals.append(("TA0007", 84, "ssh-linked-directory-enumeration"))
            for row, fact in operations:
                if fact.role == "transfer-read":
                    row.corroborated_signals.append(("TA0009", 82, "ssh-transfer-actor-opened-document"))

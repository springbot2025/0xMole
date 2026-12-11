"""Attribute Linux account changes to successful shadow/PAM records and verified process arguments."""

import re
from collections import defaultdict
from dataclasses import dataclass

from .native_linux_audit import NativeAuditCollector, _native_audit_header

HEADER = re.compile(
    r"^(?:node=([A-Za-z0-9_.-]{1,253})\s+)?type=(SYSCALL|EXECVE|ADD_USER|DEL_USER|USER_MGMT|USER_CHAUTHTOK)"
    r"\s+msg=audit\((\d{9,11})\.(\d{1,9}):(\d{1,16})\):\s+(.+)$"
)
FIELD = re.compile(r'([a-z_][a-z_0-9]*)=(?:"([^"\r\n]*)"|([^\s"\x27]+))')
ACCOUNT = re.compile(r"[a-z_][a-z0-9_.-]{0,62}\$?")
NUMBER = re.compile(r"[0-9]{1,10}")
TTY = re.compile(r"(?:/dev/)?(pts)/?([0-9]{1,6})$|(?:/dev/)?(tty)([0-9]{1,6})$")
TOOLS = {
    "useradd": {"/sbin/useradd", "/usr/sbin/useradd"},
    "passwd": {"/bin/passwd", "/usr/bin/passwd"},
    "gpasswd": {"/bin/gpasswd", "/usr/bin/gpasswd"},
    "usermod": {"/sbin/usermod", "/usr/sbin/usermod"},
}
TOOL_TOKENS = tuple(TOOLS) + tuple(t.encode().hex() for t in TOOLS)
PRIVILEGED_GROUPS = {"sudo", "wheel"}
LOGIN_SHELLS = {
    f"{base}/{shell}"
    for base in ("/bin", "/usr/bin")
    for shell in ("sh", "bash", "dash", "zsh", "ksh")
}
OP = re.compile(r"^op=(adding user|add-user|add-user-to-group|PAM:chauthtok) (.+)$")


def _fields(body):
    fields, cursor = {}, 0
    for match in FIELD.finditer(body):
        if (
            body[cursor : match.start()].strip()
            or match[1] in fields
            or (cursor and cursor == match.start())
        ):
            return {}
        fields[match[1]] = match[2] if match[2] is not None else match[3]
        cursor = match.end()
    return fields if not body[cursor:].strip() else {}


def _tty(value):
    match = TTY.fullmatch(value)
    return (match[1] or match[3]) + (match[2] or match[4]) if match else ""


def _principal(auid, session, tty):
    if not NUMBER.fullmatch(auid) or not 1000 <= int(auid) < 4294967295:
        return ()
    if (
        not NUMBER.fullmatch(session)
        or int(session) >= 4294967295
        or not (terminal := _tty(tty))
    ):
        return ()
    return auid, session, terminal


def _request(tool, args):
    if len(args) < 2 or args[0] not in {tool, *TOOLS[tool]}:
        return ()
    user = args[-1]
    if tool == "passwd":
        return (
            ("password", user, "") if len(args) == 2 and ACCOUNT.fullmatch(user) else ()
        )
    if tool == "gpasswd":
        if (
            len(args) == 4
            and args[1] in {"-a", "--add"}
            and ACCOUNT.fullmatch(args[2])
            and args[3] in PRIVILEGED_GROUPS
        ):
            return "membership", args[2], args[3]
        return ()
    if not ACCOUNT.fullmatch(user) or user == "root":
        return ()
    if tool == "usermod":
        options = args[1:-1]
        if (
            len(options) == 2
            and options[0] in {"-aG", "-Ga"}
            or len(options) == 3
            and options[0] in {"-a", "--append"}
            and options[1] in {"-G", "--groups"}
        ) and options[-1] in PRIVILEGED_GROUPS:
            return "membership", user, options[-1]
        return ()
    # A service UID, no home directory and a deliberately interactive shell are
    # all explicit operands. Ignore incomplete, conflicting and unknown options.
    flags = set()
    shell = target_id = ""
    options = iter(args[1:-1])
    for option in options:
        if option in {"-s", "--shell"} and not shell:
            shell = next(options, "")
            if shell not in LOGIN_SHELLS:
                return ()
        elif option in {"-u", "--uid"} and not target_id:
            target_id = next(options, "")
            if not NUMBER.fullmatch(target_id) or not 0 < int(target_id) < 4294967295:
                return ()
        elif option in {"--system", "--no-create-home", "--no-user-group"}:
            flags.add(
                {"--system": "r", "--no-create-home": "M", "--no-user-group": "N"}[
                    option
                ]
            )
        elif re.fullmatch("-[rMN]+", option):
            flags.update(option[1:])
        else:
            return ()
    return (
        ("interactive-system-account", user, target_id)
        if {"r", "M"} <= flags and shell
        else ()
    )


@dataclass(frozen=True, slots=True)
class Part:
    ident: str
    key: tuple
    stamp: float
    kind: str
    data: tuple


def _outcome(kind, body):
    outer, sep, inner = body.partition(" msg='")
    if not sep or not inner.endswith("'") or not (op := OP.fullmatch(inner[:-1])):
        return ()
    actor, details = _fields(outer), _fields(op[2])
    if (
        actor.get("uid") != "0"
        or details.get("res") != "success"
        or not NUMBER.fullmatch(actor.get("pid", ""))
    ):
        return ()
    login = _principal(
        actor.get("auid", ""), actor.get("ses", ""), details.get("terminal", "")
    )
    if not login:
        return ()
    image, user, account_id = (
        details.get("exe", ""),
        details.get("acct", ""),
        details.get("id", ""),
    )
    if (user and not ACCOUNT.fullmatch(user)) or (
        account_id and not NUMBER.fullmatch(account_id)
    ):
        return ()
    if (
        kind == "ADD_USER"
        and op[1] in {"adding user", "add-user"}
        and (user or account_id)
    ):
        if (
            image not in TOOLS["useradd"]
            or user == "root"
            or (account_id and not 0 < int(account_id) < 4294967295)
        ):
            return ()
        operation, group = "interactive-system-account", ""
    elif (
        kind == "USER_CHAUTHTOK"
        and op[1] == "PAM:chauthtok"
        and user
        and image in TOOLS["passwd"]
    ):
        operation, group = "password", ""
    elif (
        kind == "USER_MGMT"
        and op[1] == "add-user-to-group"
        and user
        and image in TOOLS["gpasswd"] | TOOLS["usermod"]
        and details.get("grp") in PRIVILEGED_GROUPS
    ):
        operation, group = "membership", details["grp"]
    else:
        return ()
    return login, actor["pid"], image, operation, user, account_id, group


class AccountAuditCollector:
    def __init__(self, review_context=False):
        self.review = review_context
        self.sources = {}

    def feed(self, ident, event, record):
        raw = record.get("raw_text")
        if (
            not isinstance(raw, str)
            or event.source not in {"text", "syslog"}
            or len(raw) > 16384
        ):
            return
        if not any(
            tag in raw
            for tag in (
                "type=ADD_USER ",
                "type=DEL_USER ",
                "type=USER_MGMT ",
                "type=USER_CHAUTHTOK ",
            )
        ) and (
            not ("type=SYSCALL " in raw or "type=EXECVE " in raw)
            or not any(tool in raw for tool in TOOL_TOKENS)
        ):
            return
        if not (header := _native_audit_header(event, record, HEADER)):
            return
        key, kind, body = header
        scope = key[:4]
        if kind == "SYSCALL":
            decoded = NativeAuditCollector._part(kind, body)
            if not decoded or decoded[0] != "exec":
                return
            _, image, pid, _, auid, ses, tty, _, euid = decoded
            if (
                not (login := _principal(auid, ses, tty))
                or euid != "0"
                or image not in TOOLS.get(image.rsplit("/", 1)[-1], ())
            ):
                return
            data = login, pid, image
        elif kind == "EXECVE":
            argv = NativeAuditCollector._part(kind, body)
            if not argv or (tool := argv[0].rsplit("/", 1)[-1]) not in TOOLS:
                return
            # Store even a non-qualifying launch of this same program. It
            # disambiguates possible PID reuse before a later success record.
            data = tool, _request(tool, argv)
        else:
            if not (data := _outcome(kind, body)):
                # A separate successful user creation, removal, or rename can
                # invalidate the identity of a subsequent same-name password
                # change, including when performed by a different operator.
                boundary = body.endswith(" res=success'") and (
                    kind in {"ADD_USER", "DEL_USER"}
                    or kind == "USER_MGMT"
                    and any(
                        x in body
                        for x in ("op=rename", "op=changing-name", "op=change-name")
                    )
                )
                data = ("identity-boundary",) if boundary else ()
        if scope not in self.sources:
            if len(self.sources) >= 128:
                return
            self.sources[scope] = {}
        pieces = self.sources[scope]
        if pieces is None:
            return
        if len(pieces) >= 4096 and (key, kind) not in pieces:
            self.sources[scope] = None
            return
        stamp = int(key[-3]) + int(key[-2]) / 1e9
        entry = key, kind
        pieces[entry] = (
            None if entry in pieces or not data else Part(ident, key, stamp, kind, data)
        )

    @staticmethod
    def _match(pieces):
        launches, outcomes = defaultdict(list), []
        for part in pieces.values():
            if part is None:
                continue
            if part.kind == "SYSCALL":
                args = pieces.get((part.key, "EXECVE"))
                if not args or args.data[0] != part.data[-1].rsplit("/", 1)[-1]:
                    args = None
                launches[part.data].append((part, args))
            elif part.kind != "EXECVE" and part.data != ("identity-boundary",):
                outcomes.append(part)
        joined = defaultdict(list)
        for result in outcomes:
            login, pid, image, operation, user, account_id, group = result.data
            matches = [
                (p, a)
                for p, a in launches.get((login, pid, image), ())
                if 0
                <= result.stamp - p.stamp
                <= (180 if operation == "password" else 30)
                and int(result.key[-1]) > int(p.key[-1])
            ]
            if len(matches) != 1:
                continue
            process, args = matches[0]
            if (
                not args
                or not (req := args.data[1])
                or req[0] != operation
                or (user and req[1] != user)
            ):
                continue
            if (
                operation == "membership"
                and req[2] != group
                or operation == "interactive-system-account"
                and req[2]
                and account_id
                and req[2] != account_id
            ):
                continue
            joined[login, req[1]].append((result, process, args))
        return joined

    def apply(self, rows):
        from .detection import Observation

        existing = {r.ident: r for r in rows} if self.sources else {}

        def materialize(part, user, operation):
            if part.ident not in existing:
                host = part.key[1]
                row = Observation(
                    part.ident,
                    part.stamp,
                    "text",
                    host.split(".", 1)[0],
                    "audit",
                    (operation, user),
                    (),
                    (),
                    [],
                    host_identity=host,
                    operation=operation,
                )
                existing[part.ident] = row
                rows.append(row)
            row = existing[part.ident]
            row.audit_event = part.key
            return row

        for pieces in self.sources.values():
            if not pieces:
                continue
            boundaries = [
                p
                for p in pieces.values()
                if p and (p.kind == "ADD_USER" or p.data == ("identity-boundary",))
            ]
            for (_, user), activity in self._match(pieces).items():
                for result, process, args in activity:
                    operation = result.data[3]
                    if operation == "password":
                        continue
                    peers = [process, args]
                    if operation == "interactive-system-account":
                        follow = [
                            p
                            for p in activity
                            if p[0].data[3] == "password"
                            and 0 < p[0].stamp - result.stamp <= 900
                            and p[1].stamp >= result.stamp
                        ]
                        # More than one successful creation in the same name
                        # space leaves an ambiguous identity for the password.
                        unique = (
                            sum(
                                p[0].data[3] == "interactive-system-account"
                                for p in activity
                            )
                            == 1
                        )
                        confirmed = (
                            unique
                            and len(follow) == 1
                            and not any(
                                result.stamp <= change.stamp <= follow[0][0].stamp
                                and change.key != result.key
                                for change in boundaries
                            )
                        )
                        if confirmed:
                            peers.extend(follow[0])
                        note = (
                            "Interactive operator created a system account with a login shell and no home directory. "
                            + (
                                "A second verified process then changed that account's password."
                                if confirmed
                                else "Authorization and subsequent use are unknown."
                            )
                        )
                        tactic = "TA0003"
                    else:
                        confirmed = False
                        note = (
                            f"An interactive operator added the account to {result.data[-1]}. "
                            "The site's group policy and administrative authorization are unknown."
                        )
                        tactic = "TA0004"
                    if not confirmed and not self.review:
                        continue
                    row = materialize(result, user, operation)
                    if confirmed:
                        row.corroborated_signals.append(
                            (tactic, 87, "corroborated-login-capable-system-account")
                        )
                    if not self.review or row.review_group:
                        continue
                    row.review_group = (
                        "linux-account-audit",
                        row.host_identity,
                        row.ident,
                    )
                    row.review_role = operation
                    row.review_note = note
                    row.review_activity = (operation, user)
                    row.review_signals.append((tactic, 77, operation))
                    row.witnesses = tuple(p.ident for p in peers)
                    for peer in peers:
                        witness = materialize(peer, user, operation)
                        if not witness.review_group:
                            witness.review_group = row.review_group
                            witness.review_role = "account-audit-witness"
                            witness.review_note = "Source record from the verified account management operation."
                            witness.review_activity = (peer.kind, user)

"""Attribute observed account creation to a recorded process branch using native audit."""

import re
from collections import defaultdict
from dataclasses import dataclass

from .linux_account_audit import NUMBER, _fields
from .linux_account_links import _operands, _recorded_login
from .native_linux_audit import _native_audit_header

HEADER = re.compile(
    r"^(?:node=([A-Za-z0-9_.-]{1,253})\s+)?type=(SYSCALL)\s+"
    r"msg=audit\((\d{9,11})\.(\d{1,9}):(\d{1,16})\):\s+(.+)$"
)
CALL = re.compile(r"\bsyscall=(\d{1,3})(?=\s)")
LIFECYCLE = {
    "c000003e": {
        "59": "exec",
        "322": "exec",
        "56": "clone",
        "57": "fork",
        "58": "fork",
        "60": "exit",
        "231": "exit",
    },
    "40000003": {
        "11": "exec",
        "358": "exec",
        "120": "clone",
        "2": "fork",
        "190": "fork",
        "1": "exit",
        "252": "exit",
    },
    "c00000b7": {"221": "exec", "281": "exec", "220": "clone", "93": "exit", "94": "exit"},
}
LIFECYCLE_NUMBERS = frozenset(n for calls in LIFECYCLE.values() for n in calls)
CAP = 16384
WINDOW = 180
PRIOR_EFFECTS = {
    "credential-file-open": ("TA0006", "credential-file-request"),
    "backup-entry-deleted": ("TA0040", "bulk-backup-removal-request"),
}
SOURCE_SIGNALS = {("native-audit-" + op, tactic) for op, (tactic, _) in PRIOR_EFFECTS.items()} | {
    ("native-audit-" + request, tactic) for tactic, request in PRIOR_EFFECTS.values()
}


@dataclass(frozen=True, slots=True)
class NativeProcess:
    ident: str
    key: tuple
    stamp: float
    kind: str
    pid: str
    ppid: str
    image: str
    login: tuple
    uid: str
    euid: str
    child: str = ""
    unassigned_login: bool = False

    @property
    def order(self):
        return self.stamp, int(self.key[-1])


def _process(ident, event, record):
    raw = record.get("raw_text")
    if not isinstance(raw, str) or len(raw) > 16384 or "type=SYSCALL " not in raw:
        return
    call = CALL.search(raw)
    if not call or call[1] not in LIFECYCLE_NUMBERS:
        return
    header = _native_audit_header(event, record, HEADER)
    if not header:
        return
    key, _, body = header
    f = _fields(body)
    kind = LIFECYCLE.get(f.get("arch"), {}).get(f.get("syscall"))
    if not kind or f.get("success") != "yes":
        return
    pid, ppid = f.get("pid", ""), f.get("ppid", "")
    image, uid, euid = f.get("exe", ""), f.get("uid", ""), f.get("euid", "")
    if (
        not NUMBER.fullmatch(pid)
        or not NUMBER.fullmatch(ppid)
        or int(pid) < 2
        or not image.startswith("/")
        or not image.isprintable()
        or not NUMBER.fullmatch(uid)
        or not NUMBER.fullmatch(euid)
    ):
        return
    child = ""
    if kind in {"fork", "clone"}:
        child = f.get("exit", "")
        if not NUMBER.fullmatch(child) or int(child) < 2 or child == pid:
            return
        if kind == "clone":
            flags = f.get("a0", "")
            # CLONE_THREAD lacks a separate process identity. CLONE_PARENT
            # assigns a different parent from the process that made the call.
            if not re.fullmatch(r"[a-fA-F0-9]{1,16}", flags) or int(flags, 16) & 0x18000:
                return
        kind = "fork"
    elif f.get("exit") != "0":
        return
    stamp = int(key[4]) + int(key[5]) / 1e9
    return NativeProcess(
        ident,
        key,
        stamp,
        kind,
        pid,
        ppid,
        image,
        _recorded_login(f.get("auid"), f.get("ses"), f.get("tty")),
        uid,
        euid,
        child,
        all(f.get(k) in {"-1", "unset", "4294967295"} for k in ("auid", "ses")),
    )


class ProcessScope:
    """Store successful process boundaries and kernel-reported child PIDs."""

    def __init__(self):
        self.events = []
        self.by_pid = {}
        self.births = {}
        self.by_key = {}
        self.conflicts = set()
        self.ready = False

    def prepare(self):
        if self.ready:
            return
        self.by_pid = defaultdict(list)
        self.births = defaultdict(list)
        for p in sorted(self.events, key=lambda p: p.order):
            if p.key in self.by_key:
                self.conflicts.add(p.key)
            self.by_key[p.key] = p
            self.by_pid[p.pid].append(p)
            if p.child:
                self.births[p.child].append(p)
        self.ready = True

    def parent(self, child):
        """Observed PPID is a weaker fact than an independently recorded fork."""
        low, high = child.stamp - WINDOW, child.stamp
        touches = self.by_pid.get(child.ppid, ())
        starts = [p for p in touches if p.kind == "exec" and low <= p.stamp <= high and p.order < child.order]
        if not starts:
            return None, None
        parent = starts[-1]
        between = lambda p: parent.order < p.order < child.order
        if (
            parent.key in self.conflicts
            or child.key in self.conflicts
            or int(parent.key[-1]) >= int(child.key[-1])
            or any(
                between(p)
                and (
                    p.kind in {"exec", "exit"}
                    or p.key in self.conflicts
                    or (p.image, p.ppid, p.uid, p.euid, p.login)
                    != (parent.image, parent.ppid, parent.uid, parent.euid, parent.login)
                    or not int(parent.key[-1]) < int(p.key[-1]) < int(child.key[-1])
                )
                for p in touches
            )
            or any(between(p) for p in self.births.get(parent.pid, ()))
        ):
            return None, None
        forks = [p for p in self.births.get(child.pid, ()) if between(p)]
        if len(forks) != 1:
            return (parent, None) if not forks else (None, None)
        fork = forks[0]
        if (
            fork.key in self.conflicts
            or fork.pid != parent.pid
            or fork.ppid != parent.ppid
            or fork.image != parent.image
            or fork.login != parent.login
            or fork.uid != parent.uid
            or fork.euid != parent.euid
            or any(fork.order < p.order < child.order for p in self.by_pid.get(child.pid, ()))
        ):
            return None, None
        return parent, fork

    def continuous(self, launch, stamp, serial):
        end = stamp, int(serial)
        return (
            int(launch.key[-1]) < int(serial)
            and not any(
                launch.order < p.order <= end
                and (
                    p.kind in {"exec", "exit"}
                    or p.key in self.conflicts
                    or (p.image, p.ppid, p.uid, p.euid, p.login)
                    != (launch.image, launch.ppid, launch.uid, launch.euid, launch.login)
                )
                for p in self.by_pid.get(launch.pid, ())
            )
            and not any(launch.order < p.order <= end for p in self.births.get(launch.pid, ()))
        )


class AccountOriginCollector:
    def __init__(self):
        self.scopes = {}
        self.total = 0

    def feed(self, ident, event, record):
        if event.source not in {"text", "syslog"} or not (p := _process(ident, event, record)):
            return
        scope = p.key[:4]
        if scope not in self.scopes:
            if len(self.scopes) >= 64:
                return
            self.scopes[scope] = ProcessScope()
        table = self.scopes[scope]
        if table is None:
            return
        if len(table.events) >= CAP or self.total >= 65536:
            self.total -= len(table.events)
            self.scopes[scope] = None
            return
        table.events.append(p)
        self.total += 1

    def accounts(self, account_links):
        """Yield a concrete process, argv, credited ADD_USER and its observed parent."""
        for facts in account_links.scopes.values():
            if not facts:
                continue
            args, effects, starts = defaultdict(list), defaultdict(list), defaultdict(list)
            for f in facts:
                if f.kind in {"EXECVE", "PROCTITLE"}:
                    args[f.key].append(f)
                elif f.kind == "ADD_USER" or f.kind == "invalid" and f.key:
                    effects[f.key[:4], f.pid].append(f)
                elif f.kind == "SYSCALL":
                    starts[f.key[:4], f.pid].append(f)
            for (domain, pid), creates in effects.items():
                table = self.scopes.get(domain)
                if not table:
                    continue
                table.prepare()
                for outcome in creates:
                    if outcome.kind != "ADD_USER":
                        continue
                    candidates = [
                        p
                        for p in starts[domain, pid]
                        if 0 <= outcome.clock - p.clock <= 20 and int(p.key[-1]) < int(outcome.key[-1])
                    ]
                    if len(candidates) != 1:
                        continue
                    p = candidates[0]
                    launch = table.by_key.get(p.key)
                    words = args[p.key]
                    if (
                        not launch
                        or launch.key in table.conflicts
                        or not words
                        or len({w.kind for w in words}) != len(words)
                        or len({w.actor for w in words}) != 1
                        or not (target := _operands(words[0].actor))
                        or not table.continuous(launch, outcome.clock, outcome.key[-1])
                    ):
                        continue
                    # Modern shadow-utils may report the account name first and
                    # a numeric identity later. Accept one of each if all agree.
                    nearby = [c for c in creates if 0 <= c.clock - launch.stamp <= 20]
                    if (
                        len({(bool(c.user), bool(c.uid)) for c in nearby}) != len(nearby)
                        or any(
                            c.kind != "ADD_USER"
                            or c.detail != launch.image
                            or c.login != launch.login
                            or int(c.key[-1]) <= int(launch.key[-1])
                            or c.user
                            and c.user != target[0]
                            or c.uid
                            and target[1]
                            and c.uid != target[1]
                            for c in nearby
                        )
                        or len({c.uid for c in nearby if c.uid}) > 1
                    ):
                        continue
                    chosen = max(nearby, key=lambda c: (bool(c.uid), c.clock))
                    if chosen != outcome:
                        continue
                    parent, fork = table.parent(launch)
                    if parent:
                        argv = next((w for w in words if w.kind == "EXECVE"), words[0])
                        yield launch, argv, outcome, target, parent, fork

    def _observed_effects(self, rows, native):
        """Use only completed operations independently confirmed by the existing detector."""
        requested = defaultdict(list)
        completed = []
        confirmed = {
            r.audit_event
            for r in rows
            if any(
                strength >= 80 and (reason, tactic) in SOURCE_SIGNALS
                for tactic, strength, reason in r.corroborated_signals
            )
        }
        for key in sorted(confirmed):
            if key in native.conflicts or not (a := native.actions.get(key)):
                continue
            if a.operation in PRIOR_EFFECTS:
                completed.append(a)
            else:
                requested[a.actor, a.operation].append(a)
        by_parent = defaultdict(list)
        for a in completed:
            kind = PRIOR_EFFECTS[a.operation][1]
            launches = [
                s
                for s in requested[a.actor, kind]
                if 0 <= a.stamp - s.stamp <= 10
                and s.target == a.target
                and (s.stamp, int(s.key[-1])) < (a.stamp, int(a.key[-1]))
                and a.image == s.image
                and a.parent == s.parent
            ]
            table = self.scopes.get(a.key[:4])
            if not table or len(launches) != 1:
                continue
            table.prepare()
            request = launches[0]
            child = table.by_key.get(request.key)
            if not child or not table.continuous(child, a.stamp, a.key[-1]) or child.euid != "0":
                continue
            owner, birth = table.parent(child)
            if not owner or not birth or child.login != owner.login or child.euid != owner.euid:
                continue
            # The selected PATH record and the successful syscall are two
            # physical witnesses of one action, never two independent acts.
            by_parent[owner.key].append((a, child, birth, request))
        return by_parent

    def apply(self, rows, account_links, native_audit, review_context=False):
        from .detection import Observation

        index = None
        effects = None
        for launch, argv, created, target, parent, fork in self.accounts(account_links):
            if effects is None:
                effects = self._observed_effects(rows, native_audit)
            user = target[0]
            prior = []
            if (
                fork
                and launch.login == parent.login
                and launch.euid == parent.euid == "0"
                and NUMBER.fullmatch(launch.login[0])
                and 1000 <= int(launch.login[0]) < 4294967295
                and NUMBER.fullmatch(launch.login[1])
                and int(launch.login[1]) < 4294967295
                and re.fullmatch(r"(?:pts|tty)\d+", launch.login[2])
            ):
                prior = [
                    v
                    for v in effects.get(parent.key, ())
                    if v[1].pid != launch.pid
                    and v[1].login == launch.login
                    and 0 <= launch.stamp - v[0].stamp <= WINDOW
                    and (v[0].stamp, int(v[0].key[-1])) < fork.order
                    and int(v[0].key[-1]) < int(fork.key[-1])
                ]
            # Both an observed credential-store access AND successful recovery-
            # tree destruction must come from distinct children of this one shell.
            credential = [v for v in prior if v[0].operation == "credential-file-open"]
            deletion = [v for v in prior if v[0].operation == "backup-entry-deleted"]
            pair = next(((c, d) for c in credential for d in deletion if c[1].pid != d[1].pid), ())
            strong = bool(
                pair
                and created.uid
                and parent.image
                in {
                    "/bin/sh",
                    "/usr/bin/sh",
                    "/bin/bash",
                    "/usr/bin/bash",
                    "/bin/dash",
                    "/usr/bin/dash",
                    "/bin/zsh",
                    "/usr/bin/zsh",
                    "/bin/ksh",
                    "/usr/bin/ksh",
                }
            )
            if not strong and not review_context:
                continue
            if index is None:
                index = {r.ident: r for r in rows}
            domain = launch.key[1]
            evidence = [
                (
                    created.ident,
                    created.key,
                    created.clock,
                    "ADD_USER",
                    f"Audit reports account addition for {user}, UID {created.uid or 'unspecified'}, process {launch.pid}.",
                ),
                (
                    argv.ident,
                    argv.key,
                    argv.clock,
                    argv.kind,
                    f"Audit {argv.kind} names account {user} in the useradd request.",
                ),
                (
                    launch.ident,
                    launch.key,
                    launch.stamp,
                    "exec",
                    f"Audit records useradd PID {launch.pid}, PPID {launch.ppid}.",
                ),
                (
                    parent.ident,
                    parent.key,
                    parent.stamp,
                    "parent-exec",
                    f"An earlier exec records PID {parent.pid} as {parent.image}.",
                ),
            ]
            if fork:
                evidence.append(
                    (
                        fork.ident,
                        fork.key,
                        fork.stamp,
                        "fork",
                        f"Kernel returned child PID {fork.child} to process {fork.pid}.",
                    )
                )
            for a, child, birth, request in pair:
                evidence.append(
                    (
                        birth.ident,
                        birth.key,
                        birth.stamp,
                        "fork",
                        f"Kernel returned child PID {birth.child} to process {birth.pid}.",
                    )
                )
            for ident, key, stamp, role, note in evidence if review_context else evidence[:1]:
                if ident not in index:
                    row = Observation(
                        ident,
                        stamp,
                        "text",
                        domain.split(".", 1)[0],
                        "audit",
                        (role, user),
                        (),
                        (),
                        [],
                        operation=role,
                        host_identity=domain,
                        audit_event=key,
                        review_only=not strong or ident != created.ident,
                    )
                    rows.append(row)
                    index[ident] = row
                row = index[ident]
                if row.host_identity in {"", domain.split(".", 1)[0]}:
                    row.host_identity = domain
                if review_context and not row.review_group:
                    row.review_group = ("linux-account-origin", domain, created.ident)
                    row.review_activity = (role, user)
                    row.review_role = "account-created" if ident == created.ident else "account-use-witness"
                    row.review_note = note
            root = index[created.ident]
            if strong:
                root.review_only = False
                signature = (
                    "TA0003",
                    88,
                    "account-created-after-verified-credential-access-and-recovery-destruction",
                )
                if signature not in root.corroborated_signals:
                    root.corroborated_signals.append(signature)
            if not review_context:
                continue
            if root.review_group[:1] == ("linux-account-origin",):
                signal = ("", 67, "observed-account-process-branch")
                if signal not in root.review_signals:
                    root.review_signals.append(signal)
                if not fork:
                    suffix = " The PPID matches an earlier exec; a parent-to-child fork and initiating identity are unverified."
                    if suffix not in root.review_note:
                        root.review_note += suffix
            if strong:
                # These are the successful kernel operations of the independently
                # attributed sibling programs. A parent-name or session match alone
                # is only a factual link and may never populate this list.
                root.account_origin_ids = tuple(
                    dict.fromkeys(
                        (
                            *root.account_origin_ids,
                            *(
                                part.ident
                                for action, _, _, _ in pair
                                for part in action.parts
                                if part.ident in index
                            ),
                        )
                    )
                )
            for origin in (root, index[argv.ident], index[launch.ident]):
                links = [
                    (
                        parent.ident,
                        "recorded-parent-with-kernel-fork" if fork else "earlier-exec-matches-reported-ppid",
                    )
                ]
                if fork:
                    links.append((fork.ident, "kernel-recorded-account-child"))
                for a, child, birth, request in pair:
                    links.append((birth.ident, "separate-child-of-same-parent"))
                    links.extend((p.ident, "independent-" + a.operation) for p in a.parts if p.ident in index)
                origin.account_links = tuple(dict.fromkeys((*origin.account_links, *links)))

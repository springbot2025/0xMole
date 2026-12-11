"""Match sudo grants to the UID that opened root PAM sessions after a newly observed SSH login."""
from collections import defaultdict
from dataclasses import dataclass
import re

from .linux_pam_context import _request
from .linux_pam_shadow import _shadow


SUDO = re.compile(r"sudo(?:\[([1-9]\d{0,9})\])?:\s+(.*)")
GRANT = re.compile(r"([a-z_][\w.-]{0,62})\s+: (?:TTY=(?:pts/\d+|tty\d+) ; )?PWD=(/[^;\r\n]{0,350}) "
                   r"; USER=(root|#0) ; (?:GROUP=\S+ ; )?COMMAND=(.{1,800})")
OPEN = re.compile(r"pam_unix\(sudo:session\): session opened for user root(?:\(uid=0\))? by "
                  r"(?:[a-z_][\w.-]{0,62})?\(uid=(\d{1,10})\)")
HARDWARE = {"lspci", "lsusb", "lscpu", "lsblk"}
VM_TARGET = re.compile(r"\*?(?:virtualbox|vmware|qemu|hyperv|xen)\*?", re.I)


def _kind(command):
    if _shadow(command):
        return "credential"
    if len(command) == 2 and command[1] in HARDWARE:
        return "hardware"
    if len(command) == 2 and command[1] == "systemd-detect-virt":
        return "virtualization"
    if (len(command) == 5 and command[1] == "find" and command[2] in {"/usr", "/sys", "/proc", "/etc"}
            and command[3] in {"-name", "-iname"} and VM_TARGET.fullmatch(command[4])):
        return "virtualization"
    if (len(command) == 6 and command[1] in {"sh", "bash", "dash"} and
            command[2:5] == ("-c", "command", "-v") and command[5] in HARDWARE):
        return "availability"
    return ""


@dataclass(frozen=True, slots=True)
class SudoEntry:
    ident: str
    pid: str
    clock: int
    kind: str
    user: str


class FirstLoginCommands:
    def __init__(self):
        self.streams = {}

    def feed(self, ident, line, stamp, boot):
        if not stamp or "sudo" not in line or not isinstance(boot, str):
            return
        match = SUDO.fullmatch(line, stamp[3])
        if not match:
            return
        pid, body = match.groups()
        if grant := GRANT.fullmatch(body):
            entry = SudoEntry(ident, pid or "", stamp[2], _kind(_request(grant[2], grant[4])) or "other", grant[1])
        elif opened := OPEN.fullmatch(body):
            entry = SudoEntry(ident, pid or "", stamp[2], "opened", opened[1])
        else:
            return
        key = (stamp[1], stamp[0].casefold(), boot.replace("-", "").lower())
        if key not in self.streams and len(self.streams) >= 256:
            return
        stream = self.streams.setdefault(key, [])
        if stream is not None:
            if len(stream) >= 4096:
                self.streams[key] = None
            else:
                stream.append(entry)

    def apply(self, rows, links):
        from .detection import Observation
        index = None
        for scope, facts in links.wall_scopes.items():
            if not facts:
                continue
            local = {f.local for f in facts if f.kind == "new-user"}
            streams = {key: group for key in local if
                       (group := self.streams.get((key, scope[1], scope[2]))) and
                       all(any(e.kind == kind for e in group) for kind in ("credential", "hardware", "virtualization"))}
            if not streams:
                continue
            for created, _, _, _, uid, auth, opened in links.chains(scope, True):
                group = streams.get(created.local)
                if (not group or not opened or not uid or uid != opened.uid or uid in {"0", "4294967295"}
                        or not auth.fingerprint or created.kind != "new-user" or created.ident == auth.ident):
                    continue
                by_time = defaultdict(list)
                for entry in group:
                    if opened.clock < entry.clock <= opened.clock + 300:
                        by_time[entry.clock, entry.pid].append(entry)
                pairs = []
                for entries in by_time.values():
                    if len(entries) != 2:
                        continue
                    grant, session = entries
                    if (grant.user == created.user and grant.kind not in {"other", "opened"}
                            and session.kind == "opened" and session.user == uid):
                        pairs.append(grant)
                credentials = [g.clock for g in pairs if g.kind == "credential"]
                if len(credentials) != 1:
                    continue
                end = credentials[0] + 180
                supporting = [g for g in pairs if credentials[0] < g.clock <= end]
                if not {"hardware", "virtualization"} <= {g.kind for g in supporting}:
                    continue
                stop = max(g.clock for g in supporting)
                if any(f.kind in {"accepted", "ssh-close"} and f.user == created.user and f.local == auth.local
                       and f.ident != auth.ident and auth.clock <= f.clock <= stop for f in facts):
                    continue
                if index is None:
                    index = {row.ident: row for row in rows}
                # Creation, login, and executable availability are contextual physical
                # evidence. Only the explicit credential and inventory commands receive tactics.
                selected = [(f.ident, f.kind, "") for f in (created, auth, opened)]
                for grant in [g for g in pairs if g.kind == "credential"] + supporting:
                    tactic = {"credential": "TA0006", "hardware": "TA0007", "virtualization": "TA0007"}.get(grant.kind, "")
                    selected.append((grant.ident, grant.kind, tactic))
                for ident, role, tactic in selected:
                    if ident not in index:
                        row = Observation(ident, None, "syslog", scope[1].split(".")[0], "auth", (role, created.user),
                                          (), (), [], host_identity=scope[1], operation=role)
                        index[ident] = row
                        rows.append(row)
                    row = index[ident]
                    row.review_only = False
                    signal = (tactic, 88, "new-ssh-account-with-confirmed-root-credential-and-inventory-requests")
                    if signal not in row.corroborated_signals:
                        row.corroborated_signals.append(signal)

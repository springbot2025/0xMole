"""Correlate recorded account provisioning with the public key actually accepted by sshd."""
import base64
from collections import defaultdict
from dataclasses import dataclass
import hashlib
import re

from .linux_account_audit import _fields
from .linux_account_links import _operands
from .native_linux_audit import NativeAuditCollector, _native_audit_header


HEADER = re.compile(r"^(?:node=([A-Za-z0-9_.-]{1,253})\s+)?type=(EXECVE|USER_AUTH|USER_ACCT)\s+"
                    r"msg=audit\((\d{9,11})\.(\d{1,9}):(\d{1,16})\):\s+(.+)$")
SHELLS = {prefix + shell for prefix in ("/bin/", "/usr/bin/") for shell in ("bash", "dash", "sh", "ksh", "zsh")}
BROKERS = {"/usr/bin/pkexec", "/usr/bin/sudo", "/bin/su", "/usr/bin/su"}
TYPES = {"ssh-ed25519": "ED25519", "ssh-rsa": "RSA"}
TOKEN = re.compile(r"""[ \t]*(?:(?P<op>&&|>>|>|;)|'(?P<single>[^']*)'|"(?P<double>[^"]*)"|(?P<bare>[a-zA-Z0-9_./:@%+,=~-]+))""")
IDENTITY_CHECK = re.compile(r'^argc=1\s+a0="((?:/(?:usr/)?bin/)?(?:id|whoami))"\s*$')


def _literal_commands(script):
    """Accept only simple literal argv, one optional stdout redirect and command separators."""
    if script.rstrip().endswith("&&"):
        return ()
    commands, words = [], []
    cursor, last_word = 0, -1
    redirect, target = False, ""
    while cursor < len(script):
        m = TOKEN.match(script, cursor)
        if not m:
            return ()
        cursor = m.end()
        if m.lastgroup == "op":
            if m["op"] in {">", ">>"}:
                if not words or redirect or (words[-1].isdigit() and last_word == m.start("op")):
                    return ()
                redirect = True
            else:
                if not words or redirect and not target:
                    return ()
                commands.append((words, target))
                words, redirect, target = [], False, ""
            last_word = -1
        else:
            # Joining adjacent quoted and unquoted fragments requires shell evaluation.
            if m.start() == last_word and not m.group().startswith((" ", "\t")):
                return ()
            if redirect:
                if target:
                    return ()
                target = m.group(m.lastgroup)
            else:
                words.append(m.group(m.lastgroup))
            last_word = cursor
    if redirect and not target:
        return ()
    if words:
        commands.append((words, target))
    return commands


def _fingerprint(name, encoded):
    # OpenSSH hashes the canonical SSH wire blob, not its text representation.
    if name not in TYPES or len(encoded) > 4096:
        return ""
    try:
        blob = base64.b64decode(encoded, validate=True)
    except ValueError:
        return ""
    fields = []
    offset = 0
    for _ in range(2 if name == "ssh-ed25519" else 3):
        size = int.from_bytes(blob[offset:offset+4], "big")
        offset += 4
        if not size or offset + size > len(blob):
            return ""
        fields.append(blob[offset:offset+size])
        offset += size
    if offset != len(blob) or fields[0] != name.encode():
        return ""
    if name == "ssh-ed25519" and len(fields[1]) != 32:
        return ""
    if name == "ssh-rsa" and (len(fields[1]) > 8 or len(fields[2]) < 128):
        return ""
    if name == "ssh-rsa":
        if any(v[0] >= 128 or v[0] == 0 and (len(v) < 2 or v[1] < 128) for v in fields[1:]):
            return ""
        exponent, modulus = (int.from_bytes(v, "big") for v in fields[1:])
        if exponent < 3 or not exponent % 2 or modulus.bit_length() < 1024 or not modulus % 2:
            return ""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return TYPES[name] + " SHA256:" + digest


@dataclass(frozen=True, slots=True)
class Provision:
    ident: str
    account: str
    keyfile: str
    fingerprint: str
    unrestricted: bool


def _provision(ident, argv):
    if (not argv or len(argv) != 3 or argv[0] not in SHELLS | {"sh", "bash", "dash", "ksh", "zsh"}
            or argv[1] != "-c" or len(argv[2]) > 12000):
        return
    script = argv[2]
    # Flat, literal maintenance statements only. Do not interpret shell expansions,
    # conditional branches, escapes, nested commands, or quoted control operators.
    if ".ssh/authorized_keys" not in script or any(c in script for c in "$`\\#\n\r{}|"):
        return
    user = ""
    keys, grants = [], []
    for parts, destination in _literal_commands(script.strip()):
        if parts[0] in {"sudo", "/usr/bin/sudo"}:
            parts = parts[1:]
        if not parts:
            return
        if req := _operands(parts):
            if user or destination:
                return
            user = req[0]
        elif parts[0] in {"echo", "/bin/echo", "/usr/bin/echo"} and destination:
            if not user:
                return
            body = " ".join(parts[1:]).split()
            if destination.endswith("/.ssh/authorized_keys") and len(body) >= 2:
                keys.append((destination, _fingerprint(body[0], body[1])))
            elif destination == "/etc/sudoers" or re.fullmatch(r"/etc/sudoers\.d/[\w-]+", destination):
                grants.append(" ".join(body))
        elif parts[0] not in {"mkdir", "chmod", "chown", "/usr/bin/mkdir", "/usr/bin/chmod", "/usr/bin/chown"}:
            return
        elif destination:
            return
    if not user or len(keys) != 1 or not keys[0][1]:
        return
    unrestricted = len(grants) == 1 and bool(re.fullmatch(
        re.escape(user) + r"\s+ALL\s*=\s*\(\s*ALL(?:\s*:\s*ALL)?\s*\)\s*NOPASSWD\s*:\s*ALL", grants[0]))
    return Provision(ident, user, *keys[0], unrestricted)


def _elevation(table, child):
    """Find a short observed PPID branch with an independent credential transition."""
    current = child
    seen = set()
    while current and child.stamp-current.stamp <= 120 and len(seen) < 8:
        if (current.pid in seen or current.login != child.login or not current.unassigned_login
                or current.uid != "0" or current.euid != "0"):
            break
        seen.add(current.pid)
        history = [p for p in table.by_pid[current.pid] if p.kind == "exec" and p.order <= current.order]
        if current.image in SHELLS and len(history) >= 3:
            initial, broker, shell = history[-3:]
            if (initial.image.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and "/../" not in initial.image
                    and initial.uid == initial.euid and 0 < int(initial.uid) < 65534
                    and broker.image in BROKERS and broker.uid == initial.uid and broker.euid == "0"
                    and shell == current and shell.stamp-initial.stamp <= 5
                    and initial.ppid == broker.ppid == shell.ppid and initial.login == broker.login == shell.login
                    and initial.unassigned_login and broker.unassigned_login
                    and int(initial.key[-1]) < int(broker.key[-1]) < int(shell.key[-1])
                    and all(p.key not in table.conflicts for p in (initial, broker, shell))
                    and not any(initial.order < p.order <= shell.order for p in table.births.get(current.pid, ()))
                    and not any(initial.order < p.order <= shell.order and p.kind == "exit" for p in table.by_pid[current.pid])):
                return (initial, broker, shell)
        current, _ = table.parent(current)
    return ()


class KeyProvisionCollector:
    def __init__(self):
        self.statements = {}
        self.identity_checks = {}
        self.seen = defaultdict(set)
        self.approvals = defaultdict(list)
        self.incomplete = set()
        self.total = 0

    def feed(self, ident, event, record):
        raw = record.get("raw_text")
        if (event.source not in {"text", "syslog"} or not isinstance(raw, str)
                or not any(tag in raw for tag in ("type=EXECVE ", "type=USER_AUTH ", "type=USER_ACCT "))):
            return
        parsed = _native_audit_header(event, record, HEADER)
        if not parsed:
            return
        key, kind, body = parsed
        scope = key[:4]
        if scope in self.incomplete or scope not in self.seen and len(self.seen) >= 64:
            return
        seen = self.seen[scope]
        if len(seen) >= 16384 or self.total >= 65536 or len(self.approvals[scope]) >= 2048:
            self.incomplete.add(scope)
            return
        if kind != "EXECVE":
            outer, sep, inner = body.partition(" msg='")
            if sep and inner.endswith("'"):
                details = _fields(inner[:-1])
                if details.get("exe") in BROKERS and details.get("res") == "success":
                    self.approvals[scope].append((_fields(outer).get("pid"), int(key[4])))
            return
        if key in seen:
            self.statements.pop(key, None)
            self.identity_checks.pop(key, None)
            return
        seen.add(key)
        self.total += 1
        if body.startswith("argc=1 ") and (check := IDENTITY_CHECK.fullmatch(body)):
            self.identity_checks[key] = (ident, check[1].rsplit("/", 1)[-1])
            return
        if "authorized_keys" not in body and "617574686f72697a65645f6b657973" not in body.lower():
            return
        if result := _provision(ident, NativeAuditCollector._part("EXECVE", body)):
            self.statements[key] = result

    def apply(self, rows, origins, accounts, review):
        if not self.statements:
            return
        from .detection import Observation
        by_id = {r.ident: r for r in rows}
        chains = {}
        for launch, argv, result, target, parent, _ in origins.accounts(accounts):
            provision = self.statements.get(parent.key)
            if not provision or parent.key[:4] in self.incomplete or parent.image not in SHELLS or target[0] != provision.account:
                continue
            scope = launch.key[0], launch.key[1], launch.key[3]
            if scope not in chains:
                chains[scope] = list(accounts.chains(scope, True))
            for created, start, witnesses, _, uid, auth, session in chains[scope]:
                if (start.key != launch.key or not auth or auth.fingerprint != provision.fingerprint
                        or not session or not uid or session.uid != uid or uid != result.uid):
                    continue
                factset = [created, *witnesses]
                shadow = next((f for f in factset if f.kind == "new-user"), None)
                if (not shadow or not shadow.home.startswith("/") or
                        any(part in {"", ".", ".."} for part in shadow.home[1:].split("/")) or
                        shadow.home + "/.ssh/authorized_keys" != provision.keyfile):
                    continue
                elevation = _elevation(origins.scopes[launch.key[:4]], parent)
                strong = bool(provision.unrestricted and elevation and not any(
                    pid == elevation[1].pid and abs(sec - elevation[1].stamp) <= 30
                    for pid, sec in self.approvals[launch.key[:4]]))
                if not (review or strong):
                    continue

                def materialize(ident, when, source, action, key=()):
                    host = launch.key[1]
                    if ident not in by_id:
                        by_id[ident] = Observation(ident, when, source, host.split(".", 1)[0], "audit",
                            (action, target[0]), (), (), [], host_identity=host, operation=action,
                            audit_event=key, review_only=True)
                        rows.append(by_id[ident])
                    if by_id[ident].host_identity in {"", host.split(".", 1)[0]}:
                        by_id[ident].host_identity = host
                    return by_id[ident]

                evidence = [argv, result, shadow]
                verdicts = [materialize(f.ident, None if f.local else f.clock, "text" if f.key else "syslog",
                                        f.kind, f.key) for f in evidence]
                if strong:
                    for row in verdicts:
                        row.review_only = False
                        signal = ("TA0003", 91, "elevated-account-provisioning-with-matching-ssh-key")
                        if signal not in row.corroborated_signals:
                            row.corroborated_signals.append(signal)
                    # A separate successful kernel exec records each credential transition. The named
                    # account and accepted key supply downstream corroboration on this branch.
                    for event in elevation[1:]:
                        peer = materialize(event.ident, event.stamp, "text", "process-credentials", event.key)
                        peer.review_only = False
                        peer.review_activity = (event.image, f"uid={event.uid} euid={event.euid}")
                        gain = ("TA0004", 90, "observed-credential-transition-before-attributed-provisioning")
                        if gain not in peer.corroborated_signals:
                            peer.corroborated_signals.append(gain)
                    root_shell = elevation[-1]
                    table = origins.scopes[launch.key[:4]]
                    for key, (request, tool) in self.identity_checks.items():
                        check = table.by_key.get(key)
                        if (not check or check.kind != "exec" or check.ppid != root_shell.pid
                                or check.image not in {"/bin/" + tool, "/usr/bin/" + tool}
                                or not 0 <= check.stamp - root_shell.stamp <= 120
                                or not check.unassigned_login or check.login != root_shell.login
                                or check.uid != "0" or check.euid != "0" or table.parent(check)[0] != root_shell):
                            continue
                        for ident in (request, check.ident):
                            peer = materialize(ident, check.stamp, "text", "identity-query", key)
                            peer.review_activity = (check.image, "requested current identity in the elevated shell")
                            peer.review_only = False
                            signal = ("TA0007", 86, "identity-query-from-attributed-elevated-shell")
                            if signal not in peer.corroborated_signals:
                                peer.corroborated_signals.append(signal)
                if review:
                    source = materialize(provision.ident, parent.stamp, "text", "parent-shell-key-request", parent.key)
                    source.review_activity = ("parent shell", target[0])
                    if not source.review_role:
                        source.review_role = "account-use-witness"
                    source.review_note = ("The parent shell specified a public key for this account. SSHD later accepted "
                                          "the same key. File write completion is not observed.")
                    for row in verdicts:
                        row.account_links = tuple(dict.fromkeys((*row.account_links, (source.ident, "parent-specified-matching-key"))))
                    source.account_links = tuple(dict.fromkeys((*source.account_links, (auth.ident, "same-public-key-accepted"))))
                    if strong:
                        for event in elevation:
                            materialize(event.ident, event.stamp, "text", "process-credentials", event.key)
                            peer = by_id[event.ident]
                            peer.review_activity = (event.image, f"uid={event.uid} euid={event.euid}")
                        source.review_note = ("Parent requested an unrestricted admin grant. SSHD accepted its specified key. "
                                              "An ancestor ran from a temporary directory, then a privileged broker and a root shell. "
                                              "Key and policy writes unconfirmed.")
                        for row in verdicts:
                            row.account_origin_ids = tuple(dict.fromkeys((*row.account_origin_ids, source.ident,
                                                                         *(p.ident for p in elevation))))

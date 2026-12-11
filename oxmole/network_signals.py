"""Defensive evidence signals for Linux shell, syslog and network records."""

from __future__ import annotations

import math
import re
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from ipaddress import ip_address
from typing import TYPE_CHECKING
from urllib.parse import unquote

from .event import SHA256_FINGERPRINT, zeek_sensor

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


Signal = tuple[str, int, str]

COMMAND_START = r'(?:^|[\n;&|()])[^\S\n]*(?:(?:/usr/bin/|/bin/)?sudo\b[^\S\n]+)?(?:/usr/(?:s?bin)/|/(?:s?bin)/)?'
WRITABLE = r"(?:/tmp/|/var/tmp/|/dev/shm/)"
DOWNLOAD_TO_SHELL = re.compile(r"\b(?:curl|wget)\b[^\n;&|]{4,600}\|\s*(?:(?:/usr)?/bin/)?(?:ba|da|z|k)?sh\b")
DECODE_TO_SHELL = re.compile(r"\b(?:base64|openssl)\b[^\n;&|]{0,150}(?:-d\b|--decode\b)[^\n;&|]{0,150}\|\s*(?:(?:/usr)?/bin/)?(?:ba|da|z|k)?sh\b")
WRITABLE_EXEC = re.compile(COMMAND_START + rf"(?:(?:bash|sh|python[23]?|perl)\s+)?['\"]?({WRITABLE}\.?[a-z0-9_-][\w./-]*)(?=['\"\s;&|]|$)")
WRITABLE_CHMOD = re.compile(COMMAND_START + rf"chmod\s+(?:[a-z]*\+x|[0-7]{{3,4}})\s+['\"]?{WRITABLE}[\w.]")
SSH_KEYS = re.compile(r"(?:>{1,2}\s*|\btee\s+(?:-a\s+)?)(?:['\"])?[^\r\n;|&<>]{0,180}\.ssh/authorized_keys\b")
CREDENTIAL_READ = re.compile(COMMAND_START + r"(cat|head|tail|grep|awk|sed|cp|tar|base64|scp|dd)\b[^\n;&|]{0,300}(?:/etc/(?:shadow|gshadow)|(?:^|[\s=/'\"])(?:id_rsa|id_ed25519|id_ecdsa|\.kube/config|\.aws/credentials))\b")
STAGED_ARCHIVE = re.compile(COMMAND_START + rf"(?:tar|zip|7z|gzip)\b[^\n;&|]{{0,300}}{WRITABLE}[^\n;&|]{{1,180}}\.(?:tar(?:\.gz)?|tgz|zip|gz|7z)\b")
UPLOAD_STAGED = re.compile(COMMAND_START + rf"(?:scp|rsync|curl|sftp)\b[^\n;&|]{{0,350}}{WRITABLE}[^\n;&|]{{1,180}}\.(?:tar(?:\.gz)?|tgz|zip|gz|7z)\b[^\n;&|]{{0,300}}")
REMOTE_COPY = re.compile(r"\b(?:scp|rsync)\b[^\n;&|]{0,300}@[\w.:\[\]-]+:")
HTTP_UPLOAD = re.compile(r"\bcurl\b[^\n;&|]{0,300}(?:\s-t\s|--upload-file\b|--data-binary\b)[^\n;&|]{0,350}\bhttps?://")
AUDIT_TAMPERING = re.compile(COMMAND_START + r"(?:(?:truncate\s+[^\n;&|]{0,140}|rm\s+(?:-[a-z]+\s+)?)['\"]?/var/log/(?:auth\.log|secure|audit(?:/|\b)|syslog)\b|(?:systemctl|service)\s+(?:stop\s+auditd|auditd\s+stop)\b)")
HISTORY_REMOVAL = re.compile(COMMAND_START + r"history\s+-c\b")
SCHEDULER_EDIT = re.compile(r"(?:>{1,2}\s*|\btee\s+(?:-a\s+)?)[^\r\n;|&<>]{0,120}/etc/(?:cron\.[a-z]+/|crontab\b|systemd/system/)")
LOCAL_ACCOUNT = re.compile(COMMAND_START + r"(?:useradd|adduser)\s+(?!.*(?:--system|\s-r\b))[^\n;&|]*\b[a-z][a-z0-9_-]+\b")
SUDOERS_EDIT = re.compile(r"(?:>{1,2}\s*|\btee\s+(?:-a\s+)?)[^\r\n;|&<>]{0,120}/etc/sudoers(?:\.d/|\b)")
SHELL_COMMAND_OPTION = re.compile(
    r"^(?:/(?:usr/)?(?:s?bin)/)?(?:bash|dash|sh|zsh|ksh)\s+"
    r"(?:--?[\w-]+\s+){0,3}-[a-z]*c[a-z]*\s+(['\"]?)(.+)$",
    re.DOTALL,
)
ENUMERATION = re.compile(COMMAND_START + r"(?:whoami|id|uname|last|hostname|ip\s+(?:a(?:ddr)?|r(?:oute)?)|ss\s+-[a-z]+|netstat\s+-[a-z]+)\b")
SYSLOG_DELIMITER = r"(?:\[\d+\])?:\s+|\s+(?:\d+|-)\s+(?:\S+)\s+(?:-|\[[^\n]{1,300}\])\s+"
SSH_FAILURE = re.compile(rf"\bsshd(?:{SYSLOG_DELIMITER})(?:failed (?:password|publickey)|invalid user)\b")
SSH_SUCCESS = re.compile(rf"\bsshd(?:{SYSLOG_DELIMITER})accepted (?:password|publickey|keyboard-interactive)\b")
SUDO_COMMAND = re.compile(rf"\bsudo(?:{SYSLOG_DELIMITER}).*?\bcommand=(.+)")
CRON_COMMAND = re.compile(rf"\bcron(?:{SYSLOG_DELIMITER})\([^)]+\)\s+cmd\s+\((.*)\)\s*$")
LOCAL_SESSION = re.compile(r"\bpam_unix\((?:login|su):session\):\s+session opened for user\s+|\bsystemd-logind\b[^\n]{0,180}\bnew session\s+\d+\s+of user\s+")
WEB_REQUEST = re.compile(r'"(get|post|put|patch|delete|head|options|connect)\s+(\S+)\s+http/[^" ]+"\s+(\d{3})(?=\s|$)')
PROTECTED_SYSTEM_PATH = re.compile(r"/(?:etc/(?:passwd|shadow|gshadow)|proc/self/(?:environ|cmdline)|windows/(?:win\.ini|system32/config/(?:sam|system)))\b")
EXPOSED_SECRET_PATH = re.compile(r"/(?:\.env(?:[.~][\w.-]+)?|\.git/(?:config|head)|\.aws/credentials|\.ssh/id_(?:rsa|ed25519))/?$")
INTERPRETABLE_ASSET = re.compile(r"\.(?:php[0-9]?|aspx?|jsp|jspx|cgi)(?:[/;]|$)")
UPLOAD_ASSET = re.compile(r"/(?:uploads?|attachments?|media|static|assets|tmp|cache|images?)/")
COMMAND_PARAMETER = re.compile(r"(?:^|[&;])(?:cmd|command|exec|shell|do)=\S")
SCRIPT_PARAMETER = re.compile(r"(?:^|[&;])[^=&;]{1,96}=[^&]{0,512}<script\b[^>]{0,384}>[^&]{1,1024}</script\s*>")
DNS_ALERT = re.compile(r"\b(?:dns[ _-]tunnel(?:ing)?|command[ _-]and[ _-]control|c2[ _-]channel|beacon[ _-]interval)\b")
CERT_COMMON_NAME = re.compile(r"(?:^|[,/])\s*cn=([^,/]+)")
HTTP_TERMS = ("status_code", "status", "response_status", "statuscode")
UNIX_SHELLS = frozenset({"bash", "dash", "sh", "zsh", "fish", "ksh"})
LOCAL_INSTALL_PATHS = ("/usr/local/", "/opt/")
UNIX_WEB_WORKER = re.compile(r"^(?:apache2|httpd|nginx|php-fpm(?:\d+(?:\.\d+)?)?)$")
INTERACTIVE_MODE = re.compile(r"(?:^|\s)-[a-z]*i[a-z]*(?=\s|$)")
AUDIT_FILE = re.compile(r"^/(?:etc/audit/(?:audit\.rules|auditd\.conf|rules\.d/.+\.rules)|var/log/audit/audit\.log(?:\.\d+)?)$")
PRIVATE_KEY_FILE = re.compile(r"(?:^|/)\.ssh/id_(?:rsa|ed25519|ecdsa)$")
SSH_KEY_AUTH_FILE = re.compile(r"(?:^|/)\.ssh/authorized_keys2?$")
INSTALL_WORKERS = frozenset({"apt", "apt-get", "aptitude", "dpkg", "dnf", "yum", "rpm", "zypper",
                             "pacman", "puppet", "chef-client", "ansible", "ansible-playbook"})
FILE_CHANGES = frozenset({"create", "write", "modify", "update", "append", "rename", "truncate", "delete", "remove"})
PRIVATE_KEY_READERS = INSTALL_WORKERS | {"ssh", "ssh-agent", "ssh-add", "ssh-keygen", "sshd", "sftp",
                                         "git", "rsync", "login", "passwd", "sudo", "su"}
DNS_PAYLOAD = re.compile(r"[a-z0-9_-]{32,63}")
DNS_SUFFIX_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DNS_WINDOW_SECONDS = 120
VOLATILE_PATHS = ("/tmp/", "/var/tmp/", "/dev/shm/")
TRUTHY = frozenset({"true", "t", "1"})
FALSY = frozenset({"false", "f", "0"})
ZEEK_EMPTY = {None, "", "-", "[]", "(empty)"}
CERTIFICATE_WINDOW_SECONDS = 30
CERTIFICATE_FINGERPRINT_KEY = "zeek-cert-fp"


def _shell_body(command: str) -> str:
    match = SHELL_COMMAND_OPTION.fullmatch(command)
    if match is None:
        return command
    quote, body = match.groups()
    if quote and body.endswith(quote):
        return body[:-1]
    return body


def _shell(command: str) -> list[Signal]:
    command = _shell_body(command)
    results: list[Signal] = []
    if DOWNLOAD_TO_SHELL.search(command) or DECODE_TO_SHELL.search(command):
        results.append(("TA0002", 84, "script-execution"))
    elif match := WRITABLE_EXEC.search(command):
        parts = match.group(1).split("/")
        hidden = any(part.startswith(".") and part not in {".", ".."} for part in parts)
        results.append(("TA0002", 78 if hidden else 64, "writable-execution"))
    elif WRITABLE_CHMOD.search(command):
        results.append(("TA0002", 60, "writable-execution"))

    if SSH_KEYS.search(command):
        results.append(("TA0003", 83, "authorized-key-modification"))
    if match := CREDENTIAL_READ.search(command):
        copying = match.group(1) in {"cp", "tar", "base64", "scp", "dd"}
        staged = re.match(r"[^\n;&|]{0,200}(?:>>?|\|)\s*[^\s]", command[match.end():])
        results.append(("TA0006", 85 if copying or staged else 66, "protected-credential-access"))
    if AUDIT_TAMPERING.search(command):
        results.append(("TA0112", 87, "audit-tampering"))
    if HISTORY_REMOVAL.search(command):
        results.append(("TA0005", 83, "shell-history-clearing"))
    if SCHEDULER_EDIT.search(command):
        results.append(("TA0003", 73, "scheduler-modification"))
    if LOCAL_ACCOUNT.search(command):
        results.append(("TA0003", 62, "account-creation"))
    if SUDOERS_EDIT.search(command):
        results.append(("TA0004", 80, "sudo-policy-modification"))
    if STAGED_ARCHIVE.search(command):
        results.append(("TA0009", 72, "archive-staging"))
    if UPLOAD_STAGED.search(command) and (REMOTE_COPY.search(command) or HTTP_UPLOAD.search(command)):
        results.append(("TA0010", 79, "archive-upload"))
    if not results and ENUMERATION.search(command):
        results.append(("TA0007", 51, "host-enumeration"))
    return results


def _syslog(text: str) -> list[Signal]:
    command = SUDO_COMMAND.search(text) or CRON_COMMAND.search(text)
    if command:
        return _shell(command.group(1).lstrip())
    if SSH_FAILURE.search(text):
        return [("TA0006", 50, "ssh-authentication-failure")]
    if SSH_SUCCESS.search(text):
        return [("TA0008", 51, "ssh-authentication-success")]
    if LOCAL_SESSION.search(text):
        return [("TA0002", 51, "local-session-start")]
    return []


def _web(method: str, uri: str, status: str) -> list[Signal]:
    if not uri or not method or method in {"head", "options", "connect"}:
        return []
    # Request targets are data, including when a decoded filename resembles a command.
    decoded = unquote(unquote(uri[:4096])).replace("\\", "/").casefold()
    path, _, query = decoded.partition("?")
    success = status in {"200", "201", "202", "204", "206"}
    if PROTECTED_SYSTEM_PATH.search(decoded) and ("../" in decoded or "/proc/self/" in decoded):
        return [("TA0001", 86 if success else 59, "web-protected-path-access")]
    if success and EXPOSED_SECRET_PATH.search(path):
        return [("TA0006", 74, "exposed-secret-access")]
    if SCRIPT_PARAMETER.search(query):
        return [("TA0001", 76 if success else 66, "web-script-injection-attempt")]
    if INTERPRETABLE_ASSET.search(path) and UPLOAD_ASSET.search(path):
        if COMMAND_PARAMETER.search(query):
            return [("TA0002", 85 if success else 58, "web-command-execution")]
        if success and method in {"put", "patch"}:
            return [("TA0003", 74, "web-script-write")]
    return []


def _entropy(label: str) -> float:
    length = len(label)
    return -sum((count / length) * math.log2(count / length) for count in Counter(label).values())


def dns_behavior_key(event: Event) -> tuple[str, ...] | None:
    """Return a bounded DNS candidate grouped by observed client and domain suffix."""
    if event.source != "zeek" or not event.src_ip:
        return None
    fields = event.fields
    if fields.get("rejected") in TRUTHY:
        return None
    qtype = fields.get("qtype_name") or fields.get("qtype", "")
    if qtype not in {"txt", "16", "null", "10"}:
        return None
    labels = fields.get("query", "").rstrip(".").split(".")
    if len(labels) < 3 or labels[-1] in {"arpa", "internal", "local", "localhost"}:
        return None
    payload = labels[0]
    suffix = labels[1:]
    if (not DNS_PAYLOAD.fullmatch(payload) or _entropy(payload) < 3.9 or
            not all(DNS_SUFFIX_LABEL.fullmatch(label) for label in suffix)):
        return None
    sensor = zeek_sensor(event)
    answer_status = fields.get("rcode_name") or fields.get("rcode", "")
    success = "answered" if answer_status in {"noerror", "0"} else "other"
    return ("dns-pattern", sensor, event.src_ip, ".".join(suffix), payload, success)


def refine_dns_patterns(rows: list[Observation]) -> None:
    """Promote bursts of distinct encoded queries when the server also answers."""
    groups: dict[tuple[str, ...], list[tuple[Observation, str, str]]] = defaultdict(list)
    for row in rows:
        if row.timestamp is None:
            continue
        for key in row.keys:
            if key[0] == "dns-pattern":
                groups[key[1:4]].append((row, key[4], key[5]))

    for observations in groups.values():
        observations.sort(key=lambda item: (item[0].timestamp, item[0].ident))
        window: deque[tuple[Observation, str, str]] = deque()
        payloads: Counter[str] = Counter()
        answers: Counter[str] = Counter()
        promoted: set[str] = set()
        for row, payload, status in observations:
            now = row.timestamp
            assert now is not None
            while window:
                oldest, old_payload, old_status = window[0]
                assert oldest.timestamp is not None
                if now - oldest.timestamp <= DNS_WINDOW_SECONDS:
                    break
                window.popleft()
                payloads[old_payload] -= 1
                if not payloads[old_payload]:
                    del payloads[old_payload]
                if old_status == "answered":
                    answers[old_payload] -= 1
                    if not answers[old_payload]:
                        del answers[old_payload]
            window.append((row, payload, status))
            payloads[payload] += 1
            if status == "answered":
                answers[payload] += 1
            if len(payloads) < 4 or len(answers) < 2:
                continue
            if not promoted:
                early_payloads: set[str] = set()
                for candidate, value, _ in window:
                    if value not in early_payloads:
                        candidate.signals.append(("TA0011", 82, "encoded-dns-burst"))
                        promoted.add(candidate.ident)
                        early_payloads.add(value)
                    if len(promoted) >= 4:
                        break
            elif row.ident not in promoted and payloads[payload] == 1:
                row.signals.append(("TA0011", 82, "encoded-dns-burst"))
                promoted.add(row.ident)
            if len(promoted) >= 12:
                break


def _ip_subject_certificate(fields: dict[str, str]) -> bool:
    subject = fields.get("certificate.subject", "")
    if not subject or subject != fields.get("certificate.issuer"):
        return False
    if fields.get("basic_constraints.ca") in TRUTHY or fields.get("host_cert") in FALSY:
        return False
    if fields.get("san.dns") not in ZEEK_EMPTY:
        return False
    common_name = CERT_COMMON_NAME.search(subject)
    if common_name is None:
        return False
    try:
        ip_address(common_name.group(1).strip())
    except ValueError:
        return False
    return True


def tls_fingerprint_key(event: Event, kind: str) -> tuple[str, str, str] | None:
    """Build a distinct scoped key for a server leaf digest or an X.509 digest."""
    if event.source != "zeek" or kind not in {"ssl", "x509"}:
        return None
    sensor, filename = zeek_sensor(event), event.path.rpartition("/")[2]
    if not sensor or filename != f"{kind}.json":
        return None
    if kind == "ssl":
        digest = event.fields.get("cert_chain_fps", "").partition(" ")[0]
    else:
        digest = event.fields.get("fingerprint", "")
    if SHA256_FINGERPRINT.fullmatch(digest):
        return CERTIFICATE_FINGERPRINT_KEY, sensor, digest
    return None


def _has_family(row: Observation, family: str) -> bool:
    return any(reason == family for _, _, reason in row.signals)


def _refine_fingerprint_tls(rows: list[Observation]) -> None:
    certificates: dict[tuple[str, ...], list[tuple[float, str, Observation]]] = defaultdict(list)
    sessions: list[tuple[Observation, tuple[str, ...]]] = []
    for row in rows:
        if row.timestamp is None or row.kind not in {"ssl", "x509"}:
            continue
        fingerprint = next((key for key in row.keys if key[0] == CERTIFICATE_FINGERPRINT_KEY), None)
        if not fingerprint:
            continue
        if row.kind == "x509" and _has_family(row, "self-issued-ip-certificate"):
            certificates[fingerprint].append((row.timestamp, row.ident, row))
        elif row.kind == "ssl" and _has_family(row, "legacy-tls-without-server-name"):
            sessions.append((row, fingerprint))
    for candidates in certificates.values():
        candidates.sort(key=lambda item: item[:2])
    matched = set()
    for session, fingerprint in sessions:
        stamp = session.timestamp
        assert stamp is not None
        candidates = certificates.get(fingerprint, [])
        point = bisect_left(candidates, stamp, key=lambda item: item[0])
        nearby = candidates[max(0, point - 1):point + 1]
        if not nearby:
            continue
        when, ident, certificate = min(nearby, key=lambda item: (abs(stamp - item[0]), item[1]))
        if abs(stamp - when) > CERTIFICATE_WINDOW_SECONDS:
            continue
        # A digest can repeat in independent handshakes. Never use the
        # certificate as a graph hop into another session or its neighbors.
        reason = "ip-certificate-fingerprint-matches-tls-leaf"
        session.corroborated_signals.append(("TA0011", 83, reason))
        if ident not in matched:
            certificate.corroborated_signals.append(("TA0011", 82, reason))
            matched.add(ident)


def refine_tls_patterns(rows: list[Observation]) -> None:
    """Require an observed TLS handshake before promoting IP certificate evidence."""
    sessions: dict[tuple[str, ...], list[Observation]] = defaultdict(list)
    certificates: list[Observation] = []
    for row in rows:
        if any(family == "tls-without-server-name" for _, _, family in row.signals):
            for key in row.keys:
                if key[0] == "zeek":
                    sessions[key].append(row)
        if any(family == "self-issued-ip-certificate" for _, _, family in row.signals):
            certificates.append(row)

    for certificate in certificates:
        if certificate.timestamp is None:
            continue
        matching = [
            session
            for key in certificate.keys if key[0] == "zeek"
            for session in sessions.get(key, [])
            if (session.timestamp is not None and
                abs(session.timestamp - certificate.timestamp) <= CERTIFICATE_WINDOW_SECONDS)
        ]
        if not matching:
            continue
        certificate.signals.append(("TA0011", 82, "ip-certificate-with-tls-handshake"))
        for session in matching[:6]:
            session.signals.append(("TA0011", 83, "ip-certificate-with-tls-handshake"))
    _refine_fingerprint_tls(rows)


def _zeek(event: Event) -> list[Signal]:
    fields = event.fields
    uri = fields.get("uri", "")
    if uri:
        status = next((fields[key] for key in HTTP_TERMS if fields.get(key)), "")
        return _web(fields.get("method", ""), uri, status)

    notice = " ".join(fields.get(key, "") for key in ("note", "notice", "signature", "alert", "event_type"))
    if DNS_ALERT.search(notice.replace("::", " ")):
        return [("TA0011", 88, "network-control-alert")]

    if _ip_subject_certificate(fields):
        return [("TA0011", 62, "self-issued-ip-certificate")]
    if (
        fields.get("id.resp_p") in {"443", "8443", "9443"}
        and fields.get("established") in TRUTHY
        and fields.get("resumed") not in TRUTHY
        and fields.get("server_name") in ZEEK_EMPTY
    ):
        signals = []
        if fields.get("cert_chain_fuids") not in ZEEK_EMPTY:
            signals.append(("TA0011", 60, "tls-without-server-name"))
        if fields.get("resumed") in FALSY and tls_fingerprint_key(event, "ssl"):
            signals.append(("TA0011", 60, "legacy-tls-without-server-name"))
        if signals:
            return signals

    if dns_behavior_key(event):
        return [("TA0011", 66, "encoded-dns-query")]
    return []


def _linux_file(event: Event) -> list[Signal]:
    target = event.target
    if not target.startswith("/"):
        return []
    actor_path = event.image
    actor = actor_path.rsplit("/", 1)[-1]
    parent = event.parent.rsplit("/", 1)[-1]
    volatile = actor_path.startswith(VOLATILE_PATHS)
    web_worker = bool(UNIX_WEB_WORKER.fullmatch(actor) or UNIX_WEB_WORKER.fullmatch(parent))
    changed = event.action in FILE_CHANGES
    if changed and AUDIT_FILE.fullmatch(target) and actor not in INSTALL_WORKERS | {"auditd", "logrotate"}:
        destructive = event.action in {"truncate", "delete", "remove"}
        return [("TA0112", 86 if destructive or volatile or web_worker else 65,
                 "linux-auditing-file-change")]
    if changed and SSH_KEY_AUTH_FILE.search(target):
        if actor in INSTALL_WORKERS | {"sshd", "ssh", "ssh-copy-id"}:
            return []
        return [("TA0003", 85 if volatile or web_worker else 65, "linux-authorized-key-write")]
    if (event.action in {"read", "open"} and actor and actor not in PRIVATE_KEY_READERS and
            (target in {"/etc/shadow", "/etc/gshadow"} or PRIVATE_KEY_FILE.search(target))):
        return [("TA0006", 85 if volatile or web_worker else 56, "linux-credential-file-read")]
    return []


def detect_network(event: Event) -> list[Signal]:
    """Return tactic, confidence and evidence family for an observed record."""
    if event.source == "bash":
        return _shell(event.command or event.text)
    if event.source == "syslog":
        return _syslog(event.text)
    if event.source == "web":
        if event.fields.get("uri") and event.fields.get("method"):
            return _web(event.fields["method"], event.fields["uri"],
                        event.fields.get("status_code", event.fields.get("status", "")))
        request = WEB_REQUEST.search(event.text)
        return _web(*request.groups()) if request else []
    if event.source == "zeek":
        return _zeek(event)
    if event.source == "ecar" and event.object_type == "file":
        return _linux_file(event)
    if (
        event.source == "ecar"
        and event.object_type == "process"
        and event.action == "create"
        and event.image.startswith("/")
    ):
        results = _shell(event.command)
        parent = event.parent.rsplit("/", 1)[-1]
        if event.parent.startswith("/") and parent in UNIX_SHELLS:
            results.append(("", 0, "interactive-shell-child"))
        child = event.image.rsplit("/", 1)[-1]
        if UNIX_WEB_WORKER.fullmatch(parent) and child in UNIX_SHELLS:
            interactive = INTERACTIVE_MODE.search(event.command)
            score = 86 if interactive or results else 71
            results.append(("TA0002", score, "unix-web-worker-shell"))
        return results
    return []


def _add_session_completion(start: Observation, ends: list[Observation], limit: int) -> None:
    if start.timestamp is None:
        return
    process_keys = {key for key in start.keys if key[0] in {"guid", "pid"}}
    if not process_keys:
        return
    for end in ends:
        if end.timestamp is None:
            continue
        if not 0 <= end.timestamp - start.timestamp <= limit:
            continue
        if end.activity[0] == start.activity[0] and process_keys.intersection(end.keys):
            end.signals.append(("", 79, "rare-session-process-completion"))
            return


def refine_linux_sessions(rows: list[Observation]) -> None:
    """Promote clusters of rare interactive launches, scoped to their observed session."""
    image_counts: Counter[tuple[str, str]] = Counter()
    launches: dict[tuple[str, ...], list[Observation]] = defaultdict(list)
    sessions: dict[tuple[str, ...], list[Observation]] = defaultdict(list)
    for row in rows:
        if row.source != "ecar" or row.kind not in {"auth", "process", "process_end"}:
            continue
        session = next((key for key in row.keys if key[0] == "linux-session"), None)
        if session is None:
            session = next((key for key in row.keys if key[0] == "session"), None)
        if session and row.timestamp is not None:
            sessions[session].append(row)
        if any(family == "interactive-shell-child" for _, _, family in row.signals):
            image_counts[row.host, row.activity[0]] += 1
            if session and row.timestamp is not None:
                launches[session].append(row)

    for session, session_launches in launches.items():
        rare = [row for row in session_launches if image_counts[row.host, row.activity[0]] <= 2]
        distinct = {row.activity[0] for row in rare}
        local = {image for image in distinct if image.startswith(LOCAL_INSTALL_PATHS)}
        if len(distinct) < 3 or len(local) < 2:
            continue

        rare.sort(key=lambda row: (row.timestamp, row.ident))
        selected = rare[:6]
        first_anchor = selected[0].timestamp
        assert first_anchor is not None
        members = sorted(sessions[session], key=lambda row: (row.timestamp, row.ident))
        starts = [row for row in members if row.kind == "auth" and row.activity[1] == "login"
                  and row.timestamp is not None and 0 <= first_anchor - row.timestamp <= 14400]
        if not starts:
            continue

        start = starts[-1]
        assert start.timestamp is not None
        start.signals.append(("TA0002", 86, "rare-interactive-session-start"))
        ends = [row for row in members if row.kind == "process_end"]
        for member in members:
            if member.timestamp is None or member.kind != "process":
                continue
            if not 0 <= member.timestamp - start.timestamp <= 12:
                continue
            image, command = member.activity
            role = image.rsplit("/", 1)[-1]
            if role in UNIX_SHELLS | {"login"} or (role == "systemd" and "--user" in command):
                member.signals.append(("TA0002", 84, "rare-interactive-session-start"))
            if role == "login":
                _add_session_completion(member, ends, 14400)

        for launch in selected:
            launch.signals.append(("TA0002", 83, "rare-interactive-session-execution"))
            _add_session_completion(launch, ends, 120)

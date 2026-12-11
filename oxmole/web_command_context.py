"""Identify requests carrying OS discovery argument vectors to uploaded server scripts."""

from __future__ import annotations

import base64
import binascii
from bisect import bisect_left
from collections import Counter, defaultdict
from ipaddress import ip_address
import json
import re
from urllib.parse import parse_qsl, urlsplit


_SCRIPT = re.compile(r"\.(?:php\d?|phtml|asp|aspx|jsp|cgi|cfm)$", re.I)
_VHOST_LOG = re.compile(r"([a-z0-9-]+(?:\.[a-z0-9-]+)+)[-_]access\.log(?:\.\d+)?$")
_ARG = re.compile(r"[a-zA-Z0-9/_.:@=\-]{1,180}")
_UTILITIES = {
    "id": "accounts", "who": "accounts", "whoami": "accounts", "last": "accounts",
    "ip": "network", "ifconfig": "network", "netstat": "network", "ss": "network",
    "uname": "system", "lsb_release": "system", "hostname": "system", "uptime": "system",
    "ps": "processes", "ls": "files", "df": "files", "date": "clock",
}
_SYSTEM_FILES = {
    "/etc/hosts": "network", "/etc/resolv.conf": "network",
    "/etc/group": "accounts", "/etc/passwd": "accounts",
    "/etc/os-release": "system", "/etc/profile": "system",
    "/proc/cpuinfo": "system", "/proc/meminfo": "system", "/proc/version": "system",
}


def _decode_vector(value):
    if not 4 <= len(value) <= 1536:
        return None
    try:
        if not value.startswith("["):
            value = base64.b64decode(value, altchars=b"-_", validate=True).decode("utf-8")
        if not value.startswith('["'):
            return None
        args = json.loads(value)
    except (ValueError, UnicodeError, binascii.Error, RecursionError):
        return None
    if (not isinstance(args, list) or not 1 <= len(args) <= 16 or not all(
            isinstance(arg, str) and 0 < len(arg) <= 300 and arg.isascii() and arg.isprintable() for arg in args)):
        return None
    return args


def _discovery(args, exe):
    if not all(_ARG.fullmatch(arg) for arg in args):
        return None
    if exe == "cat" and len(args) == 2 and args[1] in _SYSTEM_FILES:
        return _SYSTEM_FILES[args[1]], True
    family = _UTILITIES.get(exe)
    if not family:
        return None
    if (exe in {"ip", "ifconfig"} and any(arg in {"add", "del", "set", "replace", "up", "down"}
                                          for arg in args[1:]) or
            exe == "date" and any(arg in {"-s", "--set"} or arg.startswith("--set=") for arg in args[1:])):
        return None
    if len(args) == 1:
        return family, False
    explicit = any(arg.startswith(("-", "/")) for arg in args[1:])
    if exe == "ip":
        explicit |= args[1] in {"addr", "address", "a", "link", "route", "neigh"}
    elif exe == "ps":
        explicit |= args[1] in {"aux", "ax", "ef"}
    return (family, True) if explicit else None


def _review_action(exe, args):
    # Keep action semantics and discard credentials, URL values and query literals.
    if exe in {"curl", "wget"} and len(args) == 2:
        try:
            uri = urlsplit(args[1])
            if uri.scheme in {"http", "https"} and uri.hostname and not uri.username and not uri.password:
                return "remote-fetch", "TA0011", "Requested an HTTP download using a transfer utility"
        except ValueError:
            pass
    if exe == "cat" and len(args) == 2 and args[1].split("/")[-1] in {
            "wp-config.php", ".env", "credentials", "shadow", "id_rsa", "id_ed25519"}:
        return "read-config", "TA0006", "Requested a read of an application credential or secret configuration file"
    if exe in {"mysql", "psql"} and any(re.match(r"^\s*select\b", a, re.I) and
            re.search(r"\b(?:user_pass|password_hash|passwd|authentication_string|rolpassword)\b", a, re.I)
            for a in args[1:]):
        return "read-login-material", "TA0006", "Requested a database read of a password or password-hash field"
    if exe == "tar" and len(args) == 3 and re.fullmatch(r"-?x[vzjJ]*f", args[1]) and _ARG.fullmatch(args[2]):
        return "archive-unpack", "TA0002", "Requested archive extraction through the same server script"
    return None


def _behavior(value, review_context):
    args = _decode_vector(value)
    if not args:
        return None
    directory, sep, exe = args[0].rpartition("/")
    if sep and directory not in {"/bin", "/sbin", "/usr/bin", "/usr/sbin"}:
        return None
    direct = _discovery(args, exe)
    if direct:
        return *direct, "", f"Requested {direct[0]} discovery using {exe}"
    if review_context and (action := _review_action(exe, args)):
        family, tactic, summary = action
        return family, False, tactic, summary
    return None


def web_command_fact(event, review_context=False):
    if (event.source != "web" and not (event.source == "zeek" and event.path.endswith("/http.json"))
            or event.timestamp is None):
        return None
    fields = event.fields
    uri = fields.get("uri_raw", "")
    if ("?" not in uri or len(uri) > 3072 or fields.get("method") not in {"get", "post"} or
            not re.fullmatch("2[0-9]{2}", fields.get("status_code", ""))):
        return None
    size = fields.get("response_bytes", "") if event.source == "web" else fields.get("response_body_len", "")
    if not (size.isascii() and size.isdecimal() and len(size) <= 15 and int(size) > 0):
        return None
    path, _, query = uri.partition("?")
    # A successful fetch of a plugin or static media alone supplies no command evidence.
    if (not path.startswith("/") or path.startswith("//") or "%" in path or "\\" in path or
            any(part in {".", ".."} for part in path.split("/")) or not _SCRIPT.search(path) or
            not {"upload", "uploads", "attachments"}.intersection(path.casefold().split("/")[:-1])):
        return None
    service = fields.get("vhost", "") if event.source == "web" else fields.get("host") or event.dst_ip
    if not service and event.source == "web":
        match = _VHOST_LOG.fullmatch(event.path.rsplit("/", 1)[-1])
        service = match[1] if match else ""
    agent = fields.get("user_agent", "")
    if not service or not agent or agent == "-" or len(agent) > 256:
        return None
    if event.source == "zeek":
        service = (service, event.dst_ip, fields.get("id.resp_p", ""))
    try:
        client = str(ip_address(event.src_ip))
        params = parse_qsl(query, strict_parsing=True, max_num_fields=8, errors="strict")
    except (UnicodeError, ValueError):
        return None
    commands = [(key, behavior) for key, value in params if (behavior := _behavior(value, review_context))]
    if len(commands) != 1:
        return None
    key, behavior = commands[0]
    if not key or sum(name == key for name, _ in params) != 1:
        return None
    return (event.path, service, client, agent, path, key), *behavior


def refine_web_commands(records, review_context=False):
    groups = defaultdict(list)
    followups = defaultdict(list)
    for row, (scope, family, explicit, tactic, summary) in records:
        if tactic:
            followups[scope].append((row, family, tactic, summary))
        else:
            groups[scope].append((row, family, explicit, summary))
    for scope, batch in groups.items():
        batch.sort(key=lambda entry: (entry[0].timestamp, entry[0].ident))
        families = Counter()
        strong = start = emitted = 0
        witnesses = []
        for end, (row, family, explicit, _) in enumerate(batch):
            while row.timestamp - batch[start][0].timestamp > 90:
                _, old, flag, _ = batch[start]
                families[old] -= 1
                if not families[old]:
                    del families[old]
                strong -= flag
                start += 1
            families[family] += 1
            strong += explicit
            if strong and len(families) >= 2:
                for index in range(max(start, emitted), end + 1):
                    hit, category, _, summary = batch[index]
                    hit.corroborated_signals.append(("TA0007", 86, "os-discovery-request-to-script-in-upload-directory"))
                    if review_context and scope in followups:
                        witnesses.append((hit.timestamp, hit, category, summary))
                emitted = end + 1
        if not witnesses:
            continue
        times = [w[0] for w in witnesses]
        for hit, category, tactic, summary in followups[scope]:
            at = bisect_left(times, hit.timestamp)
            nearby = witnesses[max(0, at - 2):at + 2]
            verified = [w for w in nearby if abs(w[0] - hit.timestamp) <= 90]
            if not verified:
                continue
            hit.review_role, hit.review_note = category, summary
            hit.review_signals.append((tactic, 70, "observed-additional-command-at-verified-script"))
            for _, peer, role, note in verified:
                peer.review_role, peer.review_note = role, note
                # These aliases refer to individual source records already verified in this scope.
                hit.witnesses += (peer.ident,)
            hit.review_group = ("http-command", *scope)

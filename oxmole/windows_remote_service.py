"""Attribute a suspicious service install to its audited remote session and launch."""

from __future__ import annotations

import base64
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
import hashlib
import ipaddress
import re
from xml.etree import ElementTree


SECURITY = "microsoft-windows-security-auditing"
SCM = "service control manager"
ENCODED = re.compile(r"""(?:^|\s)[-/](?:e|ec|enc|encodedcommand)\s+["']?([A-Za-z0-9+/=]{24,8192})(?=[\s"'&|]|$)""", re.I)
SHELL = re.compile(r"""(?:^|[\s"\\])(?:powershell|pwsh)(?:\.exe)?["\s]""", re.I)
SOURCE = re.compile(r"\b(?:downloadstring|downloaddata|invoke-webrequest|invoke-restmethod)\b", re.I)
DYNAMIC = re.compile(r"\b(?:iex|invoke-expression)\b|scriptblock\s*\]\s*::\s*create\b", re.I)
SYSTEM_SHELL = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\(?:cmd|windowspowershell\\v1\.0\\powershell)\.exe")


@dataclass(frozen=True, slots=True)
class ServiceRecord:
    role: str
    host: str
    identity: tuple = ()
    peer: str = ""
    port: str = ""
    name: str = ""
    code: str = ""
    config: str = ""


def _identity(fields, prefix):
    sid = fields.get(prefix + "usersid", "")
    luid = fields.get(prefix + "logonid", "")
    if not re.fullmatch(r"s-1-(?:5-21|12-1)(?:-\d{1,10}){4}", sid):
        return ()
    return (sid, luid) if re.fullmatch(r"0x[0-9a-f]{1,16}", luid) and int(luid, 16) > 0x3e7 else ()


def _fingerprints(record, field):
    # Base64 is case-sensitive. The ordinary normalized event fields are casefolded.
    raw = record.get("raw_text", "")
    if not isinstance(raw, str) or len(raw) > 256 * 1024:
        return None
    try:
        doc = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        return None
    values = [e.text or "" for e in doc.findall("./{*}EventData/{*}Data")
              if e.get("Name", "").casefold() == field]
    if len(values) != 1 or len(values[0]) > 16384:
        return None
    value = values[0]
    switches = ENCODED.findall(value)
    if not SHELL.search(value) or len(switches) != 1:
        return None
    try:
        content = base64.b64decode(switches[0], validate=True)
        script = content.decode("utf-16le")
    except (ValueError, UnicodeError):
        return None
    if not SOURCE.search(script) or not DYNAMIC.search(script):
        return None
    return hashlib.sha256(content).hexdigest(), hashlib.sha256(value.encode()).hexdigest()


def remote_service_fact(event, record):
    if event.source != "windows" or event.timestamp is None:
        return None
    f = event.fields
    host, provider = f.get("computer", "").rstrip("."), f.get("provider")
    if not host:
        return None
    kind = event.event_id
    if provider == SECURITY and kind in {"4624", "5145", "4697"}:
        if "fail" in f.get("eventtype", ""):
            return None
        identity = _identity(f, "target" if kind == "4624" else "subject")
        if not identity:
            return None
        if kind in {"4624", "5145"}:
            try:
                ip = ipaddress.ip_address(f.get("ipaddress", ""))
                ip = getattr(ip, "ipv4_mapped", None) or ip
            except ValueError:
                return None
            if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
                return None
            if kind == "4624" and f.get("logontype") == "3":
                return ServiceRecord("logon", host, identity, str(ip), f.get("ipport", ""))
            if (kind == "5145" and f.get("sharename", "").endswith("\\ipc$") and
                    f.get("relativetargetname") == "svcctl" and f.get("objecttype") == "file"):
                # 5145 records an access check. Use only positive audit events as ancillary evidence.
                try:
                    keywords = int(f.get("keywords", "0"), 0)
                    access = int(f.get("accessmask", "0"), 0)
                except ValueError:
                    return None
                success = f.get("eventtype") == "audit_success" or keywords & (1 << 53)
                if success and not keywords & (1 << 52) and access & 2:
                    return ServiceRecord("pipe", host, identity, str(ip), f.get("ipport", ""))
            return None
        if f.get("serviceaccount") not in {"localsystem", "nt authority\\system", "s-1-5-18"}:
            return None
        role, field = "install", "servicefilename"
    elif provider == SCM and kind == "7045":
        role, field, identity = "register", "imagepath", ()
    elif ((provider == "microsoft-windows-sysmon" and kind == "1") or
          (provider == SECURITY and kind == "4688")):
        if (not re.fullmatch(r"[a-z]:\\windows\\system32\\services\.exe", event.parent) or
                not SYSTEM_SHELL.fullmatch(event.image)):
            return None
        role, field, identity = "launch-" + kind, "commandline", ()
    else:
        return None
    name = f.get("servicename", "").strip()
    if role in {"install", "register"} and (not name or len(name) > 256):
        return None
    if not SHELL.search(f.get(field, "")):
        return None
    prints = _fingerprints(record, field)
    if prints:
        return ServiceRecord(role, host, identity, name=name, code=prints[0], config=prints[1])
    return None


def refine_remote_services(records):
    if not any(f.role == "install" for _, f in records):
        return
    groups = defaultdict(list)
    installs = []
    for row, fact in records:
        key = fact.identity if fact.role in {"logon", "pipe"} else (fact.code,)
        groups[fact.host, fact.role, key].append((row, fact))
        if fact.role == "install":
            installs.append((row, fact))
    at = lambda item: item[0].timestamp
    for group in groups.values():
        group.sort(key=at)

    def unique(host, role, key, lo, hi):
        items = groups.get((host, role, key), ())
        a, b = bisect_left(items, lo, key=at), bisect_right(items, hi, key=at)
        return items[a] if b == a + 1 else None

    for row, install in installs:
        stamp, host = row.timestamp, install.host
        account = unique(host, "logon", install.identity, stamp - 120, stamp + 1)
        if not account:
            continue
        lateral = ("TA0008", 89, "authenticated-remote-install-of-fetch-and-evaluate-service")
        row.corroborated_signals.append(lateral)
        if lateral not in account[0].corroborated_signals:
            account[0].corroborated_signals.append(lateral)
        pipe = unique(host, "pipe", install.identity, account[0].timestamp - 1, stamp + 1)
        if pipe and pipe[1].peer == account[1].peer and (
                not pipe[1].port or not account[1].port or pipe[1].port == account[1].port):
            pipe[0].corroborated_signals.append(lateral)
        key = (install.code,)
        other = unique(host, "register", key, stamp - 4, stamp + 4)
        if other and other[1].name == install.name and other[1].config == install.config:
            other[0].corroborated_signals.append(lateral)
        if not unique(host, "install", key, stamp - 30, stamp + 30):
            continue
        for role in ("launch-1", "launch-4688"):
            launch = unique(host, role, key, stamp - 3, stamp + 25)
            if launch:
                launch[0].corroborated_signals.append(("TA0002", 90, "scm-started-exact-remote-service-script"))

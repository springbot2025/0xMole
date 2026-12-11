"""Connect an observed tool write and a reverse-forward process request by the same eCAR actor."""
import ipaddress
import re
import shlex
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass

from .ecar_identity import _uuid


IMAGE = re.compile(r"(?:[a-z]:|\\device\\harddiskvolume[1-9]\d*)\\windows\\(?:system32|syswow64)\\plink\.exe")
HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", re.I)
SHELL = {"powershell.exe", "pwsh.exe"}


def _remote(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return bool(HOSTNAME.fullmatch(value)) and not value.lower().endswith(".localhost")
    return not (address.is_loopback or address.is_unspecified or address.is_multicast)


def _reverse_request(command, path):
    if not isinstance(command, str) or len(command) > 2048 or any(c in command for c in "\r\n\0"):
        return False
    try:
        words = [w.removeprefix('"').removesuffix('"') for w in shlex.split(command, posix=False)]
    except ValueError:
        return False
    if not words or len(words) > 24:
        return False
    first = words[0].lower()
    # Windows commonly logs an NT image path and a DOS argv[0]. Only the two
    # observed native paths identify the staged binary across records.
    if first not in {path, "plink.exe"} and not (
            path.startswith("\\device\\") and re.match(r"^[a-z]:\\", first) and IMAGE.fullmatch(first)
            and first.partition("\\windows\\")[2] == path.partition("\\windows\\")[2]):
        return False
    options, endpoints = {}, []
    args = iter(words[1:])
    for word in args:
        if word in {"-R", "-P", "-l", "-pw", "-i"}:
            value = next(args, "")
            if not value or value.startswith("-") or word in options:
                return False
            options[word] = value
        elif word not in {"-ssh", "-batch", "-N", "-T", "-4", "-6"}:
            endpoints.append(word)
    if len(endpoints) != 1 or not _remote(endpoints[0].rsplit("@", 1)[-1]):
        return False
    if "-P" in options and not _port(options["-P"]):
        return False
    parts = options.get("-R", "").split(":")
    return (len(parts) == 3 and _port(parts[0]) and _port(parts[2])
            and parts[1].lower() in {"localhost", "127.0.0.1"})


def _port(s):
    return s.isascii() and s.isdecimal() and len(s) <= 5 and 0 < int(s) < 65536


@dataclass(frozen=True, slots=True)
class ForwardFact:
    scope: tuple
    actor: str
    role: str
    other_path: str = ""


def forward_fact(event, record):
    if event.source != "ecar" or event.timestamp is None or event.object_type not in {"file", "process"}:
        return None
    fields = event.fields
    host = fields.get("hostname", "").rstrip(".")
    actor = _uuid(fields.get("actorid", ""))
    if not host:
        return None
    other_path = ""
    if event.object_type == "file":
        if event.action not in {"create", "write", "modify", "delete", "remove", "rename"}:
            return None
        path = fields.get("file_path", "")
        # A rename involving the executable invalidates the observed version.
        if event.action == "rename" and IMAGE.fullmatch(fields.get("new_path", "")):
            if IMAGE.fullmatch(path) and path != fields["new_path"]:
                other_path = path
            path = fields["new_path"]
        if not IMAGE.fullmatch(path):
            return None
        role = ("write" if event.action in {"write", "create"} and event.image.rsplit("\\", 1)[-1] in SHELL
                and actor and _uuid(fields.get("objectid", "")) else "change")
    else:
        path = event.image
        if (event.action != "create" or not IMAGE.fullmatch(path) or not actor
                or not _uuid(fields.get("objectid", "")) or actor == fields["objectid"]
                or event.parent.rsplit("\\", 1)[-1] not in SHELL):
            return None
        prop = record.get("properties")
        raw = prop.get("command_line") if isinstance(prop, dict) else None
        if not isinstance(raw, str) or raw.casefold() != event.command or not _reverse_request(raw, path):
            return None
        role = "launch"
    return ForwardFact((host, path), actor, role, other_path)


def refine_forwards(records):
    mutations = defaultdict(list)
    launches = []
    for row, fact in records:
        if fact.role == "launch":
            row.review_activity = (fact.scope[1], "reverse forwarding requested to a loopback service")
            launches.append((row, fact))
        else:
            mutations[fact.scope].append((row.timestamp, row, fact))
            if fact.other_path:
                mutations[fact.scope[0], fact.other_path].append((row.timestamp, row, fact))
    for versions in mutations.values():
        versions.sort(key=lambda v: v[0])
    for row, launch in launches:
        versions = mutations.get(launch.scope, ())
        pos = bisect_left(versions, row.timestamp, key=lambda v: v[0])
        if not pos or pos < len(versions) and versions[pos][0] == row.timestamp:
            continue
        stamp, written, writer = versions[pos-1]
        if (pos > 1 and versions[pos-2][0] == stamp or row.timestamp - stamp > 7200
                or writer.role != "write" or writer.actor != launch.actor):
            continue
        written.corroborated_signals.append(("", 85, "same-process-staged-forwarding-tool"))
        row.corroborated_signals.append(("TA0011", 88, "same-process-launched-staged-reverse-forward"))

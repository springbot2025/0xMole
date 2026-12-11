"""Corroborate a bulk private-key export with a file written by its recorded PowerShell instance."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
import re

from .event import Event


VAR = r"(\$[a-z_][a-z0-9_]{0,62})"
SHELL = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\windowspowershell\\v1\.0\\powershell\.exe")
GUID = re.compile(r"(\{?)([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(\}?)")
ENUMERATE = re.compile(r"^\s*" + VAR + r"\s*=\s*get-childitem\s+(?:-path\s+)?"
                       r"""['"]?cert:\\localmachine(?:\\my)?['"]?\s+-recurse\s*;?\s*$""", re.M)
LOOP = re.compile(r"^\s*foreach\s*\(\s*" + VAR + r"\s+in\s+" + VAR + r"\s*\)", re.M)
RANDOM = re.compile(r"^\s*" + VAR + r"\s*=\s*\[(?:system\.)?io\.path\]::getrandomfilename\(\)\s*;?\s*$", re.M)
DEST = re.compile(r'^\s*' + VAR + r'\s*=\s*"\$env:userprofile\\(downloads|desktop)\\'
                  + VAR + r'\.(pfx|p12)"\s*;?\s*$', re.M)
EXPORT = re.compile(r"^\s*export-pfxcertificate\s+([^\r\n;|]{1,900})\s*;?\s*$", re.M)
ASSIGN = re.compile(r"^\s*" + VAR + r"\s*=", re.M)
OUTPUT = re.compile(r"[a-z]:\\users\\([^\\/]+)\\(downloads|desktop)\\[a-z0-9]{8}\.[a-z0-9]{3}\.(pfx|p12)")


def _destination(script: str) -> tuple[str, str] | None:
    if ("export-pfxcertificate" not in script or "<#" in script or '@"' in script or "@'" in script):
        return None
    statements = [list(pattern.finditer(script)) for pattern in (ENUMERATE, LOOP, RANDOM, DEST, EXPORT)]
    if not all(len(matches) == 1 for matches in statements):
        return None
    store, loop, name, dest, command = (matches[0] for matches in statements)
    if not store.start() < loop.start() < name.start() < dest.start() < command.start():
        return None
    item, source = loop.groups()
    output, directory, filename, ext = dest.groups()
    args = command[1].split()
    def arg(option):
        if args.count(option) == 1 and args.index(option) + 1 < len(args):
            return args[args.index(option) + 1]
        return ""
    assignments = ASSIGN.findall(script)
    if (source != store[1] or filename != name[1] or len({source, item, filename, output}) != 4 or
            any(assignments.count(var) != 1 for var in (source, output, filename)) or item in assignments or
            arg("-cert") != item or arg("-filepath") != output):
        return None
    return directory, ext


@dataclass(frozen=True, slots=True)
class CertificateFact:
    host: str
    pid: str
    role: str
    guid: str = ""
    user: str = ""
    directory: str = ""
    extension: str = ""


def certificate_fact(event: Event) -> CertificateFact | None:
    if event.source != "windows" or event.timestamp is None or event.event_id not in {"1", "5", "11", "4104"}:
        return None
    fields = event.fields
    host = fields.get("computer", "").strip().rstrip(".")
    if not host:
        return None
    if event.event_id == "4104":
        if (fields.get("provider") != "microsoft-windows-powershell" or
                fields.get("messagenumber") != "1" or fields.get("messagetotal") != "1"):
            return None
        pid = fields.get("executionprocessid", "")
        if not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or not (dest := _destination(event.command)):
            return None
        return CertificateFact(host, pid, "script", directory=dest[0], extension=dest[1])
    if fields.get("provider") != "microsoft-windows-sysmon" or not event.pid or not SHELL.fullmatch(event.image):
        return None
    value = GUID.fullmatch(event.process_guid)
    if not value or bool(value[1]) != bool(value[3]) or not value[2].strip("0-"):
        return None
    guid = value[2]
    if event.event_id == "1":
        username = fields.get("user", "").rsplit("\\", 1)[-1]
        privileged = fields.get("integritylevel") == "high" and username not in {"system", "local service", "network service"}
        return CertificateFact(host, event.pid, "launch", guid, username if privileged else "")
    if event.event_id == "5":
        return CertificateFact(host, event.pid, "exit", guid)
    if target := OUTPUT.fullmatch(event.target):
        return CertificateFact(host, event.pid, "file", guid, target[1], target[2], target[3])
    return None


def refine_certificates(pairs) -> None:
    if not any(fact.role == "script" for _, fact in pairs):
        return
    actors = defaultdict(lambda: defaultdict(list))
    for row, fact in sorted(pairs, key=lambda p: (p[0].timestamp, p[0].ident)):
        actors[fact.host, fact.pid][fact.role].append((row, fact))
    stamp = lambda pair: pair[0].timestamp
    for roles in actors.values():
        launches, scripts = roles["launch"], roles["script"]
        for script, plan in scripts:
            i = bisect_right(launches, script.timestamp, key=stamp)
            if not i:
                continue
            start, proc = launches[i - 1]
            if (not proc.user or script.timestamp - start.timestamp > 1800
                    or i > 1 and launches[i - 2][0].timestamp == start.timestamp):
                continue
            writes = roles["file"]
            begin = bisect_left(writes, script.timestamp, key=stamp)
            stop = bisect_right(writes, script.timestamp + 3, key=stamp)
            for material, file in writes[begin:stop]:
                if (file.guid, file.user, file.directory, file.extension) != (
                        proc.guid, proc.user, plan.directory, plan.extension):
                    continue
                earliest = max(start.timestamp, material.timestamp - 3)
                first = bisect_left(scripts, earliest, key=stamp)
                last = bisect_right(scripts, material.timestamp, key=stamp)
                if any(other.ident != script.ident and other_plan.directory == file.directory and
                       other_plan.extension == file.extension for other, other_plan in scripts[first:last]):
                    continue
                if (i < len(launches) and launches[i][0].timestamp <= material.timestamp or
                        any(fact.guid == proc.guid and exit_row.timestamp <= material.timestamp
                            for exit_row, fact in roles["exit"])):
                    continue
                script.corroborated_signals.append(("TA0006", 91, "observed-bulk-private-key-export"))
                material.corroborated_signals.append(("TA0006", 89, "observed-private-key-export-file"))
                break

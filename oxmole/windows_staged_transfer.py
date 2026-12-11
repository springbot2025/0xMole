"""Associate an observed deceptive executable, its file write, and a later outbound transfer request."""
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
import ntpath
import re
import shlex
from urllib.parse import urlsplit

from .ecar_identity import _uuid
from .investigation_coverage import DOCUMENT_IMAGE
from .windows_forward_context import _remote


LOCAL = re.compile(r"[a-z]:\\[^<>:\"|?*\r\n]+")
SYSMON = "microsoft-windows-sysmon"


def _local(path):
    return bool(LOCAL.fullmatch(path) and not path.endswith("\\") and
                all(c not in {"", ".", ".."} for c in path[3:].split("\\")))


def _requested(image, command):
    if len(command) >= 2000 or not any(k in command for k in ("-exfiltrate", "--upload-file")):
        return False
    try:
        words = [word.strip('"') for word in shlex.split(command, posix=False)]
    except ValueError:
        return False
    if not words or words[0] not in {image, ntpath.basename(image)}:
        return False
    args = words[1:]
    def operand(flag):
        if args.count(flag) != 1:
            return ""
        i = args.index(flag) + 1
        return args[i] if i < len(args) and not args[i].startswith("-") else ""
    def local_operand(flag):
        # Test whether the request names a drive-local file. Duplicate internal
        # separators do not change that property. Keep native image paths exact.
        return _local(re.sub(r"\\+", lambda _: "\\", operand(flag)))
    if args.count("-exfiltrate") == 1:
        return local_operand("-file") and _remote(operand("-ftpserver"))
    if ntpath.basename(image) != "curl.exe" or not local_operand("--upload-file"):
        return False
    destinations = [s for s in args if s.startswith(("ftp://", "ftps://", "https://", "sftp://"))]
    try:
        return len(destinations) == 1 and _remote(urlsplit(destinations[0]).hostname or "")
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class Fact:
    ident: str
    when: float
    host: str
    actor: str
    pid: str
    image: str
    path: str
    kind: str


class StagedTransfers:
    def __init__(self):
        self.processes = defaultdict(list)
        self.writes = defaultdict(list)
        self.transfers = []
        self.count = 0

    def feed(self, ident, event):
        if (event.source != "windows" or event.timestamp is None or self.count > 32768 or
                event.event_id not in {"1", "11", "23", "26"} or event.fields.get("provider") != SYSMON
                or event.fields.get("channel") != SYSMON + "/operational"):
            return
        image = event.image
        host = event.fields.get("computer", "").rstrip(".")
        actor = _uuid(event.process_guid.strip("{}"))
        if not host:
            return
        if event.event_id == "1":
            if not actor or not _local(image) or not event.pid:
                return
            if DOCUMENT_IMAGE.search(image):
                kind = "origin"
            elif _requested(image, event.command):
                kind = "transfer"
            else:
                return
            path = image
        else:
            path = event.target
            if not path.endswith((".exe", ".com", ".scr")) or not _local(path):
                return
            kind = "write" if event.event_id == "11" else "delete"
        self.count += 1
        fact = Fact(ident, event.timestamp, host, actor, event.pid, image, path, kind)
        if kind == "origin":
            self.processes[host, actor].append(fact)
        elif kind == "transfer":
            self.transfers.append(fact)
        else:
            self.writes[host, path].append(fact)

    def apply(self, rows):
        if self.count > 32768 or not self.transfers or not self.processes:
            return
        by_id = {r.ident: r for r in rows}
        for versions in self.writes.values():
            versions.sort(key=lambda f: f.when)
        for transfer in self.transfers:
            versions = self.writes.get((transfer.host, transfer.image), ())
            i = bisect_left(versions, transfer.when, key=lambda f: f.when)
            if not i or i < len(versions) and versions[i].when == transfer.when:
                continue
            last = versions[i-1]
            if (last.kind != "write" or last.actor == transfer.actor or not last.actor or
                    transfer.when - last.when > 420 or i > 1 and versions[i-2].when == last.when):
                continue
            origin = self.processes.get((transfer.host, last.actor), ())
            if len(origin) != 1:
                continue
            writer = origin[0]
            if (writer.image != last.image or writer.pid != last.pid or not 0 <= last.when - writer.when <= 150 or
                    any(f.ident not in by_id for f in (writer, last, transfer))):
                continue
            for fact, tactic in ((writer, "TA0002"), (last, ""), (transfer, "TA0010")):
                row = by_id[fact.ident]
                row.corroborated_signals.append((tactic, 90, "document-named-program-wrote-launched-outbound-transfer-client"))
                if fact == transfer:
                    row.review_activity = (fact.image, "explicit local file and remote destination in the transfer request")

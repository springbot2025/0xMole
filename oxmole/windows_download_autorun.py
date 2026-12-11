"""Correlate a literal download, native file creation, Run value set, and observed execution."""

from collections import defaultdict
from dataclasses import dataclass
import ntpath
import re
import shlex
from urllib.parse import urlsplit

from .ecar_identity import _uuid
from .windows_forward_context import _remote
from .windows_signals import AUTORUN_KEY, AUTORUN_STAGING, NATIVE_POWERSHELL, autorun_operands
from .windows_staged_transfer import SYSMON, _local


WINROOT = re.compile(r"[a-z]:\\windows\\[^\\]+\.exe")
REG = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\reg\.exe")
CMD = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\cmd\.exe")
PS_COMMAND = re.compile(r'("[^"]+"|[^ ]+)\s+(?:-(?:noprofile|noninteractive)\s+)*-(?:command|c)\s+(.+)')
CMD_REG = re.compile(r'(?:"[^"]+\\cmd\.exe"|[a-z]:\\windows\\(?:system32|syswow64)\\cmd\.exe|cmd(?:\.exe)?)\s+/c\s+(.+)')
BARE_EXE = re.compile(r"[\w.-]+\.exe")


def eligible(path):
    return (path.endswith(".exe") and _local(path) and
            (WINROOT.fullmatch(path) or AUTORUN_STAGING.match(path)))


def download_path(image, command):
    invocation = PS_COMMAND.fullmatch(command)
    if not invocation or invocation[1].strip('"') not in {"powershell", "powershell.exe", image}:
        return ""
    body = invocation[2].strip()
    if not body:
        return ""
    if body[0] == body[-1] == '"':
        body = body[1:-1]
    if any(c in body for c in '$;&|\x60{}()\r\n'):
        return ""
    try:
        args = shlex.split(body, posix=False)
    except ValueError:
        return ""
    if args[:1] != ["invoke-webrequest"]:
        return ""
    if args[1:2] == ["-uri"]:
        args.pop(1)
    if len(args) != 4 or args[2] != "-outfile":
        return ""
    source, target = args[1].strip("'\""), args[3].strip("'\"")
    if not eligible(target):
        return ""
    try:
        uri = urlsplit(source)
        if uri.scheme in {"http", "https"} and _remote(uri.hostname or "") and not uri.username:
            return target
    except ValueError:
        pass
    return ""


def reg_key(key):
    return key.replace("hkey_local_machine\\", "hklm\\", 1).replace("hkey_current_user\\", "hkcu\\", 1)


@dataclass(frozen=True, slots=True)
class Fact:
    ident: str
    stamp: float
    host: str
    guid: str
    pid: str
    image: str
    user: str


class DownloadAutorun:
    def __init__(self):
        self.requests = defaultdict(list)
        self.mutations = defaultdict(list)
        self.regs = defaultdict(list)
        self.values = defaultdict(list)
        self.wrappers = defaultdict(list)
        self.starts = defaultdict(list)
        self.count = 0

    def feed(self, ident, event):
        code, f = event.event_id, event.fields
        if (event.source != "windows" or code not in {"1", "11", "13", "23", "26"} or
                event.timestamp is None or f.get("provider") != SYSMON or
                f.get("channel") != SYSMON + "/operational" or self.count > 32768):
            return
        host = f.get("computer", "").rstrip(".")
        if not host:
            return
        image = event.image
        guid = _uuid(event.process_guid.strip("{}"))
        actor = host, guid
        row = Fact(ident, event.timestamp, host, guid, event.pid, image, event.user)
        if code in {"11", "23", "26"} and eligible(event.target):
            self.mutations[host, event.target].append((row, code))
        elif not guid or not event.pid:
            return
        elif code == "13" and REG.fullmatch(image) and f.get("eventtype") == "setvalue":
            key, _, name = event.target.rpartition("\\")
            if not name or not AUTORUN_KEY.fullmatch(key) or key.startswith("\\"):
                return
            self.values[actor].append((row, reg_key(key), name, f.get("details", "").strip('"')))
        elif code == "1" and NATIVE_POWERSHELL.fullmatch(image) and "invoke-webrequest" in event.command:
            target = download_path(image, event.command)
            if not target or not event.user:
                return
            self.requests[host, target].append(row)
        elif code == "1" and REG.fullmatch(image):
            op = autorun_operands(event.command)
            if not op or not op[1] or op[0].startswith("\\") or not event.user:
                return
            self.regs[actor].append((row, reg_key(op[0]), op[1], op[2],
                                     _uuid(event.parent_guid.strip("{}")), event.ppid, event.parent))
        elif code == "1" and CMD.fullmatch(image):
            if "currentversion\\run" not in event.command or not (m := CMD_REG.fullmatch(event.command)):
                return
            body = m[1]
            if body[0] == body[-1] == '"':
                body = body[1:-1]
            if any(c in body for c in "&|<>%!^"):
                return
            op = autorun_operands(body)
            if not op:
                return
            self.wrappers[actor].append((row, reg_key(op[0]), op[1], op[2]))
        elif code == "1" and eligible(image) and event.user:
            original = f.get("originalfilename", "")
            if not BARE_EXE.fullmatch(original) or original == ntpath.basename(image):
                return
            self.starts[host, ntpath.basename(image)].append(row)
        else:
            return
        self.count += 1

    def apply(self, rows):
        if self.count > 32768 or not self.regs or not self.requests:
            return
        by_id = {row.ident: row for row in rows}
        for actor, ops in self.regs.items():
            if len(ops) != 1:
                continue
            reg, key, name, data, parent_guid, parent_pid, parent_image = ops[0]
            if not (eligible(data) or BARE_EXE.fullmatch(data)):
                continue
            values = [v for v,k,n,d in self.values.get(actor, ()) if (k,n,d) == (key,name,data)
                      and v.pid == reg.pid and v.image == reg.image and 0 <= v.stamp-reg.stamp <= 10]
            if len(values) != 1:
                continue
            value = values[0]
            starts = [s for s in self.starts.get((reg.host, ntpath.basename(data)), ())
                      if s.user == reg.user and 0 <= s.stamp-value.stamp <= 900
                      and (s.image == data or BARE_EXE.fullmatch(data) and WINROOT.fullmatch(s.image))]
            if len(starts) != 1:
                continue
            start = starts[0]
            path_key = reg.host, start.image
            requests = [r for r in self.requests.get(path_key, ()) if r.user == reg.user and
                        0 <= reg.stamp-r.stamp <= 900]
            if len(requests) != 1:
                continue
            request = requests[0]
            versions = [(r, code) for r, code in self.mutations.get(path_key, ())
                        if request.stamp <= r.stamp <= start.stamp]
            if len(versions) != 1:
                continue
            write, code = versions[0]
            if (code != "11" or write.guid != request.guid or write.pid != request.pid or
                    write.image != request.image or write.stamp > value.stamp or write.stamp-request.stamp > 120):
                continue
            evidence = [(request,"TA0011"), (write,"TA0011"), (reg,"TA0003"), (value,"TA0003"), (start,"TA0002")]
            if any(r.ident not in by_id for r,_ in evidence):
                continue
            wrappers = [w for w,k,n,d in self.wrappers.get((reg.host,parent_guid), ()) if
                        (k,n,d) == (key,name,data) and w.pid == parent_pid and w.image == parent_image
                        and w.user == reg.user and 0 <= reg.stamp-w.stamp <= 10]
            if len(wrappers) == 1 and wrappers[0].ident in by_id:
                evidence.append((wrappers[0],"TA0003"))
            for fact, tactic in evidence:
                row = by_id[fact.ident]
                row.corroborated_signals.append((tactic, 90, "downloaded-program-written-registered-and-launched"))
                row.witnesses = tuple(dict.fromkeys((*row.witnesses, *(r.ident for r,_ in evidence if r != fact))))
            by_id[start.ident].review_note = "Process creation confirms execution. The event does not identify a logon trigger."

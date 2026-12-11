"""Associate a directly invoked local script with a separate native file operation."""
import base64
from collections import defaultdict
from dataclasses import dataclass
import ntpath
import re
import shlex

from .ecar_identity import _uuid
from .event import original_windows_command
from .windows_signals import CONSOLE_ENCODING, NATIVE_POWERSHELL, WINRM_ENCODED
from .windows_staged_transfer import _local, _requested


DIRECT_FILE = re.compile(
    r'^"?(?:[a-z]:\\windows\\(?:system32|syswow64)\\windowspowershell\\v1\.0\\)?powershell(?:\.exe)?"?'
    r'(?:\s+-(?:noninteractive|noni|noprofile|nop|sta|nologo))*\s+-file\s+(?:"([^"\r\n]+)"|([^\s"\r\n]+))$', re.I)
LITERAL_SCRIPT = re.compile(r"""(?:&\s+(?:"([^"\r\n]+)"|'([^'\r\n]+)')|(?:&\s+)?([^\s'"&\r\n]+))""")
ARCHIVE = re.compile(r"[a-z]:\\(?:windows\\temp|users\\[^\\]+\\appdata\\local\\temp)"
                     r"\\(?:e?mails?|mailboxes?|messages|outlook)(?:[-_ .][a-z0-9_. -]{1,64})?\.(?:zip|7z|pst|mbox)")
MANAGED = re.compile(r"[a-z]:\\(?:windows|program files(?: \(x86\))?|programdata)\\")
WINRM_HOST = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\wsmprovhost\.exe")
LIMIT = 8192


def script_operand(event, record):
    if not NATIVE_POWERSHELL.fullmatch(event.image):
        return ""
    if "-file " in event.command and (m := DIRECT_FILE.fullmatch(event.command)):
        target = m[1] or m[2]
    elif "-enc" in event.command:
        original = original_windows_command(record)
        m = WINRM_ENCODED.fullmatch(original.strip())
        if not m or original.strip().casefold() != event.command:
            return ""
        try:
            text = base64.b64decode(m[1], validate=True).decode("utf-16le")
        except (ValueError, UnicodeError):
            return ""
        m = LITERAL_SCRIPT.fullmatch(CONSOLE_ENCODING.sub("", text, count=1).strip())
        if not m:
            return ""
        target = next(v for v in m.groups() if v).casefold()
    else:
        return ""
    if (not target.endswith(".ps1") or not _local(target) or any(c in target for c in "$%;&(){}[]")
            or MANAGED.match(target)):
        return ""
    return target


@dataclass(frozen=True, slots=True)
class Instance:
    ident: str
    stamp: float
    host: str
    guid: str
    pid: str
    parent_guid: str
    parent_pid: str
    image: str
    parent_image: str
    user: str
    role: str
    target: str


def linked(parent, child, seconds):
    return (parent.host == child.host and parent.guid == child.parent_guid and parent.pid == child.parent_pid
            and parent.image == child.parent_image and parent.user == child.user
            and 0 <= child.stamp-parent.stamp <= seconds)


class WindowsScriptLaunch:
    def __init__(self):
        self.processes = {}
        self.writes = defaultdict(list)
        self.count = 0

    def feed(self, ident, e, raw):
        f = e.fields
        if (e.source != "windows" or e.event_id not in {"1", "11"} or e.timestamp is None or
                f.get("provider") != "microsoft-windows-sysmon" or self.count > LIMIT or
                f.get("channel") != "microsoft-windows-sysmon/operational"):
            return
        host = f.get("computer", "").rstrip(".")
        guid = _uuid(e.process_guid.strip("{}"))
        if not host or not guid or not e.pid or not e.user:
            return
        target = ""
        if e.event_id == "11":
            if not ARCHIVE.fullmatch(e.target):
                return
            role, target = "mail archive", e.target
        elif NATIVE_POWERSHELL.fullmatch(e.image):
            target = script_operand(e, raw)
            if target:
                role = "script"
            elif WINRM_HOST.fullmatch(e.parent):
                role = "remote host"
            else:
                return
        elif _requested(e.image, e.command):
            role = "file transfer"
        elif (not MANAGED.match(e.image) and _local(e.image) and NATIVE_POWERSHELL.fullmatch(e.parent)
              and f.get("integritylevel") == "system" and not f.get("company", "").strip("- ")
              and re.search(r"(?:mail|mapi)", ntpath.basename(e.image))):
            try:
                args = [s.strip('"') for s in shlex.split(e.command,posix=False)]
            except ValueError:
                return
            if (len(args) != 2 or args[0] not in {e.image, ntpath.basename(e.image)} or
                    args[1] not in {"--extract", "-extract", "--export", "--export-mailbox"}):
                return
            role = "mail extraction"
        else:
            return
        self.count += 1
        row = Instance(ident,e.timestamp,host,guid,e.pid,_uuid(e.parent_guid.strip("{}")),e.ppid,
                       e.image,e.parent,e.user,role,target)
        if role == "mail archive":
            self.writes[host,guid].append(row)
        else:
            key = (host,guid)
            self.processes[key] = row if key not in self.processes else None

    def apply(self, rows):
        if not self.processes or self.count > LIMIT:
            return
        index = {r.ident:r for r in rows}
        for tool in self.processes.values():
            if not tool or tool.role not in {"mail extraction","file transfer"} or tool.ident not in index:
                continue
            script = self.processes.get((tool.host,tool.parent_guid))
            if not script or script.role != "script" or script.ident not in index or not linked(script, tool, 60):
                continue
            parent = self.processes.get((tool.host,script.parent_guid))
            remote = script if WINRM_HOST.fullmatch(script.parent_image) else parent
            if remote != script and (not remote or remote.role != "remote host" or not linked(remote,script,60)):
                continue
            if not remote.parent_guid or not remote.parent_pid:
                continue
            if tool.role == "mail extraction":
                if (ntpath.dirname(tool.image) != ntpath.dirname(script.target) or
                        tool.user not in {"nt authority\\system","s-1-5-18"}):
                    continue
                output = [f for f in self.writes.get((tool.host,tool.guid),())
                          if f.pid == tool.pid and f.image == tool.image and f.user == tool.user
                          and 0 <= f.stamp-tool.stamp <= 60 and f.ident in index]
                if len(output) != 1:
                    continue
                action = index[tool.ident]
                action.corroborated_signals.append(("TA0009",90,"remote-mail-extraction-produced-temporary-archive"))
                action.witnesses = tuple(dict.fromkeys((*action.witnesses,script.ident,output[0].ident)))
                action.review_note = "The extraction tool created a mail-named archive. Its contents are not recorded."
            elif not any(t == "TA0010" and q >= 80 for t,q,_ in index[tool.ident].corroborated_signals):
                continue
            launcher = index[script.ident]
            launcher.corroborated_signals.append(("",84,"literal-script-with-independently-supported-child-action"))
            launcher.witnesses = tuple(dict.fromkeys((*launcher.witnesses,tool.ident)))
            launcher.review_activity = (script.image, "Started a local script with a verified child action")

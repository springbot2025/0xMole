"""Read PowerShell pipeline execution details in native module logs and eCAR SHELL records."""
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address
import re

from .ecar_identity import UUID


HEAD = re.compile(r'commandinvocation\(([a-z][\w-]{1,63})\): "\1"')
BIND = re.compile(r'parameterbinding\(([\w-]+)\): name="(\w+)"; value="([^"\r\n]{0,256})"')
PROPERTY_VALUE = re.compile(r'parameterbinding\(set-itemproperty\): name="value"; value="([^\r\n]{1,512})"')
PS = re.compile(r'(?:(?:[a-z]:|\\device\\harddiskvolume\d+)\\windows\\(?:system32|syswow64)'
                r'\\windowspowershell\\v1\.0\\)?powershell(?:\.exe)?')
ENCODING = re.compile(r'[a-z0-9+/]{32,}={0,2}')
DISCOVERY_CLASSES = {"win32_networkadapterconfiguration": "network configuration",
                     "win32_networkadapter": "network configuration", "win32_process": "processes",
                     "win32_service": "services", "win32_operatingsystem": "operating system",
                     "win32_computersystem": "computer", "win32_useraccount": "accounts"}
NAMED_DISCOVERY = {"get-domaincontroller": "domain controllers", "get-addomaincontroller": "domain controllers",
                   "get-process": "processes", "get-netipconfiguration": "network configuration",
                   "get-adcomputer": "domain computers"}
PING = re.compile(r'"?(?:[a-z]:\\windows\\(?:system32|syswow64)\\)?ping(?:\.exe)?"?'
                  r'\s+-n\s+1\s+-w\s+(\d{1,4})\s+([0-9a-f:.]+)')
MAINTENANCE = re.compile(r'"?(?:[a-z]:\\windows\\(?:system32|syswow64)\\)?schtasks(?:\.exe)?"?'
                         r'\s+/run\s+/tn\s+"?\\microsoft\\windows\\diskcleanup\\silentcleanup"?\s+/i')
SETTINGS_HANDLER = r"hkcu:\software\classes\ms-settings\shell\open\command"
COMMAND_VALUE = re.compile(r'^"?(?:[a-z]:\\windows\\(?:system32|syswow64)\\'
                           r'(?:windowspowershell\\v1\.0\\powershell|cmd)\.exe)"?\s+\S')
WMI_COMPONENTS = {"__eventfilter": "WMI event filter", "commandlineeventconsumer": "WMI command consumer",
                  "activescripteventconsumer": "WMI script consumer"}
MAX_RECORDS = 4096


def _hidden_encoded(host):
    """Check flags of the PowerShell host executable, never switches inside a script or argument."""
    tokens = host.split()
    if (not 5 <= len(tokens) <= 16 or not PS.fullmatch(tokens[0].strip('"')) or
            tokens[-2] not in {"-e", "-ec", "-enc", "-encodedcommand"} or not ENCODING.fullmatch(tokens[-1])):
        return False
    flags = tokens[1:-2]
    hidden = False
    while flags:
        option = flags.pop(0)
        if (len(option) >= 2 and "-windowstyle".startswith(option) and flags
                and flags[0] in {"1", "hidden"}):
            flags.pop(0)
            hidden = True
        elif option not in {"-nop", "-noprofile", "-noni", "-noninteractive", "-sta", "-nologo"}:
            return False
    return hidden


def _invocation(event):
    fields = event.fields
    if event.source == "ecar" and event.object_type == "shell" and event.action == "command":
        if not PS.fullmatch(event.image):
            return
        context = fields.get("context_info", "")
    elif (event.source == "windows" and event.event_id == "4103"
          and fields.get("provider") == "microsoft-windows-powershell"
          and fields.get("channel") == "microsoft-windows-powershell/operational"):
        context = fields.get("contextinfo", "")
    else:
        return
    lines = fields.get("payload", "").splitlines()
    if not lines or not (first := HEAD.fullmatch(lines[0].strip())):
        return
    details = {}
    for line in context.splitlines():
        key, sep, value = line.strip().partition(" = ")
        if sep:
            if key in details:
                return
            details[key] = value
    command = first[1]
    if (details.get("command name") != command or details.get("command type") not in {"cmdlet", "function"}
            or not _hidden_encoded(details.get("host application", ""))):
        return
    params = {}
    for line in lines[1:]:
        # Only initial scalar bindings for this invocation may supply a target.
        # Output objects and quoted script bodies can themselves contain arbitrary text.
        item = BIND.fullmatch(line.strip())
        if not item and command == "set-itemproperty" and params.get("path") == SETTINGS_HANDLER:
            # A registry command value may itself contain quotes. Its boundary is
            # one recorded binding line. Never parse its text as another invocation.
            value = PROPERTY_VALUE.fullmatch(line.strip())
            if value and "value" not in params:
                params["value"] = value[1]
                continue
        if not item or item[1] != command:
            break
        if item[2] in params:
            return
        params[item[2]] = item[3]
    scope = fields.get("hostname") or fields.get("computer")
    identity = tuple(details.get(k, "") for k in ("host id", "runspace id", "pipeline id", "sequence number"))
    if (not scope or event.timestamp is None or not all(UUID.fullmatch(u) and u.strip("0-") for u in identity[:2])
            or not all(n.isascii() and n.isdecimal() and len(n) <= 18 for n in identity[2:])):
        return
    native = fields.get("actorid", "")
    actor = native if UUID.fullmatch(native) and native.strip("0-") else identity[0]
    family, target = "", ""
    if command in {"get-wmiobject", "get-ciminstance"} and details["command type"] == "cmdlet":
        target = DISCOVERY_CLASSES.get(params.get("class") or params.get("classname"), "")
        family = "discovery"
    elif command in NAMED_DISCOVERY:
        target, family = NAMED_DISCOVERY[command], "discovery"
    elif command == "invoke-arpscan" and details["command type"] == "function":
        target, family = "ARP discovery attempt", "probe"
    elif details["command type"] == "cmdlet" and any(
            params.get(flag) not in {None, "false", "0"} for flag in ("whatif", "clientonly")):
        return
    elif (command in {"set-wmiinstance", "new-ciminstance"} and details["command type"] == "cmdlet"
          and params.get("namespace", "").strip("\\") == r"root\subscription"
          and (params.get("arguments") or params.get("property")) == "system.collections.hashtable"):
        cls = params.get("class") or params.get("classname")
        if cls == "__filtertoconsumerbinding":
            target, family = "permanent WMI filter-to-consumer binding", "subscription"
        elif cls in WMI_COMPONENTS:
            target = WMI_COMPONENTS[cls]
            family = "filter" if cls == "__eventfilter" else "consumer"
    elif (details["command type"] == "cmdlet" and command in {"set-itemproperty", "new-itemproperty"}
          and params.get("path") == SETTINGS_HANDLER):
        if params.get("name") == "delegateexecute" and params.get("value") == "":
            target, family = "per-user settings handler delegate write", "delegate"
        elif params.get("name") == "(default)" and COMMAND_VALUE.match(params.get("value", "")):
            target, family = "per-user settings handler interpreter command", "handler"
    elif (command == "start-process" and details["command type"] == "cmdlet"
          and re.fullmatch(r"[a-z]:\\windows\\system32\\fodhelper\.exe", params.get("filepath", ""))
          and params.get("windowstyle") in {"hidden", "1"}):
        target, family = "hidden launch request for an auto-elevating system utility", "elevation"
    if not target:
        return
    return (scope, *identity), (scope, actor), command, family, target


@dataclass(frozen=True, slots=True)
class Invocation:
    ident: str
    stamp: float
    source: str
    actor: tuple
    command: str
    family: str
    target: str
    pipeline: tuple
    sequence: int


class PowerShellModuleAudit:
    def __init__(self):
        self.invocations = {}
        self.related = defaultdict(list)
        self.related_count = 0

    def feed(self, ident, event):
        if (event.source == "ecar" and event.object_type == "process" and event.action == "open"
                and self.related_count < MAX_RECORDS and event.timestamp is not None and PS.fullmatch(event.image)
                and re.fullmatch(r'"?[a-z]:\\windows\\system32\\lsass\.exe"?', event.command)):
            actor, obj = event.fields.get("actorid", ""), event.fields.get("objectid", "")
            if (actor != obj and all(UUID.fullmatch(v) and v.strip("0-") for v in (actor, obj))
                    and event.fields.get("hostname")):
                # No access mask is present in some eCAR deployments. A handle
                # request can qualify separate inventory, not a credential read.
                self.related[event.fields["hostname"], actor, "protected process"].append(event.timestamp)
                self.related_count += 1
            return
        if (event.source == "ecar" and event.object_type == "process" and event.action == "create"
                and self.related_count < MAX_RECORDS and event.timestamp is not None
                and event.image.endswith(("\\ping.exe", "\\schtasks.exe"))):
            actor = event.fields.get("actorid", "")
            if not UUID.fullmatch(actor) or not actor.strip("0-"):
                return
            host = event.fields.get("hostname", "")
            command = event.command
            role = ""
            if event.image.endswith("\\ping.exe") and (m := PING.fullmatch(command)) and 0 < int(m[1]) <= 1000:
                try:
                    addr = ip_address(m[2])
                except ValueError:
                    return
                if not (addr.is_loopback or addr.is_unspecified or addr.is_multicast):
                    role = "probe"
            elif event.image.endswith("\\schtasks.exe") and MAINTENANCE.fullmatch(command):
                role = "elevation"
            if role:
                self.related[host, actor, role].append(event.timestamp)
                self.related_count += 1
            return
        fact = _invocation(event)
        if not fact:
            return
        key, actor, cmd, family, target = fact
        row = Invocation(ident, event.timestamp, event.source, actor, cmd, family, target, key[:-1], int(key[-1]))
        if key in self.invocations:
            prev = self.invocations[key]
            if (prev and (prev.stamp, prev.command, prev.family, prev.target) == (row.stamp, cmd, family, target)
                    and (prev.source != row.source or prev.actor == row.actor)):
                if (row.source != "ecar", ident) < (prev.source != "ecar", prev.ident):
                    self.invocations[key] = row
            else:
                self.invocations[key] = None
        elif len(self.invocations) < MAX_RECORDS:
            self.invocations[key] = row

    def apply(self, rows, review_context):
        from .detection import Observation

        discovery = defaultdict(list)
        components = defaultdict(list)
        facts = [r for r in self.invocations.values() if r is not None]
        for r in facts:
            if r.family == "discovery":
                discovery[r.actor].append(r)
            elif r.family in {"filter", "consumer", "delegate", "handler"}:
                components[r.actor, r.pipeline, r.family].append(r)
        related_tactic = {}
        for r in facts:
            if r.family not in {"subscription", "elevation"}:
                continue
            expected = ("filter", "consumer") if r.family == "subscription" else ("delegate", "handler")
            previous = [[p for p in components.get((r.actor, r.pipeline, role), ())
                         if 0 < r.sequence-p.sequence <= 64 and 0 <= r.stamp-p.stamp <= 60]
                        for role in expected]
            if all(len(group) == 1 for group in previous):
                tactic = "TA0003" if r.family == "subscription" else "TA0004"
                related_tactic.update((p.ident, tactic) for group in previous for p in group)
                related_tactic[r.ident] = tactic
        index = {r.ident: r for r in rows} if facts else {}
        for r in facts:
            tactic = related_tactic.get(r.ident, "")
            if (r.family == "discovery" and any(abs(ts-r.stamp) <= 1200
                    for ts in self.related.get((*r.actor, "protected process"), ())) and any(
                    other.target != r.target and abs(other.stamp-r.stamp) <= 1200 for other in discovery[r.actor])):
                tactic = "TA0007"
            elif r.family == "subscription":
                tactic = "TA0003"
            elif r.family == "probe" and any(0 <= ts-r.stamp <= 600 for ts in self.related.get((*r.actor, r.family), ())):
                tactic = "TA0007"
            elif r.family == "elevation" and any(0 <= r.stamp-ts <= 300 for ts in self.related.get((*r.actor, r.family), ())):
                tactic = "TA0004"
            if not tactic and not review_context:
                continue
            row = index.get(r.ident)
            if row is None:
                row = Observation(r.ident, r.stamp, r.source, r.actor[0].split(".")[0], "shell",
                                  (r.command, r.target), (), (), [], host_identity=r.actor[0], operation="invoke")
                rows.append(row)
            row.review_activity = (r.command, r.target)
            if tactic:
                row.corroborated_signals.append((tactic, 86, "recorded-module-invocation:" + r.target))
                row.review_only = False
            elif not row.signals and not row.corroborated_signals:
                row.review_signals.append(("", 62, "unconfirmed-module-invocation"))
                row.review_only = True

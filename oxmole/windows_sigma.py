"""Evaluate a pinned, attributed subset of Sigma on typed local Windows telemetry."""

from __future__ import annotations

import json
import ntpath
import re
import shlex
import sys
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from .event import MAX_FIELD

SYSMON = "microsoft-windows-sysmon"
EVENTS = {"1": "process_creation", "10": "process_access", "11": "file_event", "13": "registry_set"}
WINDOWS_PATH = re.compile(r"[a-z]:\\[^:\r\n]+")
SYSTEM_TOOL = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\([^\\]+)\.exe")
STAGED = re.compile(
    r"(?:[a-z]:\\(?:temp|windows\\temp|perflogs|users\\public)\\|\\users\\[^\\]+\\(?:appdata\\local\\temp|desktop|downloads|contacts|pictures|favou?rites)\\)"
)
SCRIPT = re.compile(
    r"(?:get-wmiobject|gwmi|get-ciminstance|gcim)\s+(?:(?:-class|-classname)\s+)?win32_shadowcopy\s*\|\s*(?:remove-wmiobject|rwmi|remove-ciminstance|rcim)(?:\s+-confirm:\$false)?"
)
MACHINE = ("hklm\\", "hkey_local_machine\\")
MAX_PER_HOST_RULE = 96
MAX_MATCH_GROUPS = 256


@lru_cache(maxsize=1)
def _corpus():
    data = json.loads(Path(__file__).with_name("windows_sigma_rules.json").read_text(encoding="utf8"))
    by_category = defaultdict(list)
    for rule in data["rules"]:
        by_category[rule["category"]].append(rule)
    return by_category


def _category(e):
    f = e.fields
    if e.source == "windows":
        provider, channel = f.get("provider"), f.get("channel")
        if provider == SYSMON and channel == SYSMON + "/operational":
            if e.event_id == "13" and f.get("eventtype", "setvalue") != "setvalue":
                return ""
            return EVENTS.get(e.event_id, "")
        if (
            provider == "microsoft-windows-security-auditing"
            and channel == "security"
            and e.event_id == "4719"
        ):
            return "security"
        if (
            provider in {"microsoft-windows-powershell", "powershellcore"}
            and channel == provider + "/operational"
            and e.event_id == "4104"
            and f.get("messagenumber", "1") == f.get("messagetotal", "1") == "1"
        ):
            return "ps_script"
        return ""
    if e.source != "ecar" or not WINDOWS_PATH.fullmatch(f.get("image_path", "")):
        return ""
    return {
        ("process", "create"): "process_creation",
        ("process", "open"): "process_access",
        ("file", "create"): "file_event",
        ("registry", "modify"): "registry_set",
    }.get((e.object_type, e.action), "")


def _ecar_fields(f):
    # These aliases describe the same primitive. Do not map generic writes to
    # FileCreate, Linux EXEC to Windows ProcessCreate, or a request to an effect.
    aliases = {
        "image": "image_path",
        "sourceimage": "image_path",
        "targetimage": "target_image_path",
        "calltrace": "call_trace",
        "grantedaccess": "granted_access",
        "commandline": "command_line",
        "targetfilename": "file_path",
        "targetobject": "registry_key",
        "details": "registry_value",
        "computer": "hostname",
    }
    return {key: f[source] for key, source in aliases.items() if source in f}


def _group(clauses, fields):
    for clause in clauses:
        for field, op, require_all, values in clause:
            actual = fields.get(field)
            if not actual or len(actual) >= MAX_FIELD:
                break
            predicate = {
                "equals": actual.__eq__,
                "contains": actual.__contains__,
                "endswith": actual.endswith,
                "startswith": actual.startswith,
            }[op]
            if not (all if require_all else any)(predicate(value) for value in values):
                break
        else:
            return True
    return False


def _literal_rule(rule, fields):
    for negate, every, selectors in rule["condition"]:
        matches = (_group(rule["groups"][i], fields) for i in selectors)
        if (all if every else any)(matches) == negate:
            return False
    return True


def _argv(fields, wanted):
    command = fields.get("commandline", "")
    image = fields.get("image", "")
    tool = SYSTEM_TOOL.fullmatch(image)
    if (
        not tool
        or tool[1] != wanted
        or not command
        or len(command) > 2048
        or any(c in command for c in "&|<>^%\r\n")
    ):
        return ()
    try:
        args = [v.strip('"') for v in shlex.split(command, comments=False, posix=False)]
    except ValueError:
        return ()
    if not args or args[0] not in {image, wanted, wanted + ".exe"}:
        return ()
    return tuple(args[1:])


def _staged_file(path):
    return (
        WINDOWS_PATH.fullmatch(path)
        and STAGED.search(path)
        and ntpath.normpath(path) == path
        and not any(c in path for c in '<>"|*?')
        and all(component.rstrip(" .") == component for component in path.split("\\"))
    )


def _guard(key, f):
    # Upstream literals are necessary. These additional checks disambiguate
    # targets, effects, negative filters with missing fields, and harmless flags.
    image = f.get("image", "")
    target = f.get("targetfilename", "")
    reg = f.get("targetobject", "")
    value = f.get("details", "")
    if key == "lsass-access":
        mask = f.get("grantedaccess", "")
        if not re.fullmatch("0x[0-9a-f]{1,8}", mask):
            return False
        access = int(mask, 16)
        return (
            bool(access & 0x10)
            and bool(SYSTEM_TOOL.fullmatch(f.get("sourceimage", "")))
            and bool(SYSTEM_TOOL.fullmatch(f.get("targetimage", "")))
            and bool(re.search(r"\\comsvcs\.dll(?:[+|]|$)", f.get("calltrace", "")))
        )
    if key == "rdp-control":
        args = _argv(f, "mstsc")
        dest = next((a[3:] for a in args if a.startswith("/v:")), "")
        local = f.get("computer", "").split(".")[0]
        return (
            len(args) == 4
            and bool(local)
            and bool(re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", dest))
            and dest.split(".")[0] not in {local, "localhost", "127", "0"}
            and "/control" in args
            and "/noconsentprompt" in args
            and any(re.fullmatch(r"/shadow:[1-9][0-9]*", a) for a in args)
        )
    if key == "trace-session":
        args = _argv(f, "logman")
        return (
            len(args) in {2, 3}
            and args[0] in {"stop", "delete"}
            and (len(args) == 2 or args[2] == "-ets")
            and re.fullmatch(
                r"(?:circular kernel context logger|eventlog-[a-z0-9.-]+|sysmon trace|sysmondnsetwsession)",
                args[1],
            )
        )
    if key == "recovery-setting":
        args = _argv(f, "bcdedit")
        if args[:1] not in {("/set",), ("-set",)}:
            return False
        rest = args[1:]
        if rest[:1] in {("{current}",), ("{default}",)}:
            rest = rest[1:]
        return rest in {("recoveryenabled", "no"), ("bootstatuspolicy", "ignoreallfailures")}
    if key == "shadow-script":
        return bool(SCRIPT.fullmatch(f.get("scriptblocktext", "").strip()))
    if key == "audit-state":
        tokens = f.get("auditpolicychanges", "").split()
        return bool(tokens) and all(v in {"%%8448", "%%8450"} for v in tokens)
    if key in {"lsass-file", "directory-db"}:
        if not (_staged_file(target) and WINDOWS_PATH.fullmatch(image)):
            return False
        if key == "lsass-file":
            return bool(re.fullmatch(r"lsass(?:[._-]?[0-9]+)?\.dmp", ntpath.basename(target)))
        return ntpath.basename(target) == "ntds.dit"
    if not reg.startswith(MACHINE) or not value or len(value) >= MAX_FIELD:
        return False
    if key == "antivirus-filter":
        return reg.endswith(r"\filtermanager\fltmgrdevdriveallowantivirusfilter")
    if key == "dsrm-logon":
        return value == "dword (0x00000002)"
    if key == "eventlog-path":
        return bool(
            _staged_file(value)
            and value.endswith(".evtx")
            and any(
                reg.endswith("\\" + channel + "\\file") for channel in ("security", "system", "application")
            )
        )
    if key == "hidden-task":
        return reg.endswith(r"\index")
    if key == "netsh-helper":
        return bool(
            re.search(r"\\software\\microsoft\\netsh\\[^\\]+$", reg)
            and _staged_file(value)
            and value.endswith(".dll")
        )
    if key == "powershell-audit":
        return reg.endswith(
            (
                r"\modulelogging\enablemodulelogging",
                r"\scriptblocklogging\enablescriptblocklogging",
                r"\transcription\enabletranscripting",
            )
        )
    return False


def match_event(e):
    category = _category(e)
    if not category or not e.host or e.timestamp is None:
        return ()
    f = _ecar_fields(e.fields) if e.source == "ecar" else e.fields
    return tuple(rule for rule in _corpus()[category] if _guard(rule["key"], f) and _literal_rule(rule, f))


class WindowsSigmaCollector:
    def __init__(self):
        self.groups = {}

    def feed(self, ident, e):
        for rule in match_event(e):
            host = e.fields.get("computer") or e.fields.get("hostname") or e.host
            key = (host, rule["id"])
            if key not in self.groups:
                if len(self.groups) >= MAX_MATCH_GROUPS:
                    continue
                self.groups[key] = (rule, [])
            hits = self.groups[key][1]
            if len(hits) < MAX_PER_HOST_RULE:
                hits.append((ident, e.timestamp, e.source, e.host, e.image, e.target))

    def apply(self, rows):
        from .detection import Observation

        if not self.groups:
            return
        index = {r.ident: r for r in rows}
        for (host, _), (rule, hits) in self.groups.items():
            reason = f"SigmaHQ {rule['id']} ({rule['author']})"
            # Keep the attribution for emitted rule matches while the prediction
            # contract carries only record IDs and tactic IDs.
            print(
                json.dumps(
                    {
                        "event": "SigmaHQ match",
                        "rule": rule["id"],
                        "author": rule["author"],
                        "source": rule["url"],
                        "license": "DRL-1.1",
                        "physical_ids": [h[0] for h in hits],
                    },
                    ensure_ascii=True,
                    separators=(",", ":"),
                ),
                file=sys.stderr,
            )
            for ident, ts, source, short, image, target in hits:
                if ident not in index:
                    row = Observation(
                        ident,
                        ts,
                        source,
                        short,
                        rule["category"],
                        (image, target),
                        (),
                        (),
                        [],
                        host_identity=host,
                    )
                    index[ident] = row
                    rows.append(row)
                row = index[ident]
                row.review_only = False
                row.corroborated_signals.append((rule["tactic"], 82, reason))

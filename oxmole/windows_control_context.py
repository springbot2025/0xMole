"""Scope Defender protection changes and RunOnceEx registry writes to observed effects."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .windows_signals import AUTORUN_TARGET

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


_DEFENDER = "microsoft-windows-windows defender"
_SYSMON = "microsoft-windows-sysmon"
_GUID = re.compile(r"\{?([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\}?")
_SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe"}
_HIVE = r"(?:hklm|hkey_local_machine)\\software\\(?:policies\\)?microsoft\\windows defender"
_CONTROL = re.compile(
    rf"(?P<hive>{_HIVE}|default)\\real-time protection\\"
    r"(?P<setting>disablerealtimemonitoring|disablescriptscanning)\s*=\s*(?:0x0*)?(?P<value>[01])"
)
_EXCLUSION = re.compile(rf"(?P<hive>{_HIVE})\\exclusions\\(?P<kind>paths|processes|extensions)\\"
                        r"(?P<item>[^\r\n]{1,1024}?)\s+=\s+(?P<value>0x[0-9a-f]{1,8}|[0-9]{1,10})")
_DISABLE = re.compile(
    r'(?:"[^"]+\\(?:powershell|pwsh)\.exe"|(?:[^\s"]+\\)?(?:powershell|pwsh)(?:\.exe)?)'
    r'(?:\s+-(?:noprofile|noninteractive|nologo))*\s+-(?:command|c)\s+"?'
    r'set-mppreference\s+-(disablerealtimemonitoring|disablescriptscanning)\s+\$true"?'
)
_DEPEND = re.compile(
    r"(?:hklm|hkey_local_machine)\\software\\(?:wow6432node\\)?microsoft\\windows"
    r"\\currentversion\\runonceex\\[^\\]+\\depend\\[^\\]+"
)
_DLL = re.compile(r'(?:[a-z]:\\|\\\\)[^"<>|:*?\r\n]+\.dll')
_REMOTE_EVAL = re.compile(
    r'(?:"(?:[^"]+\\)?(?:powershell|pwsh)(?:\.exe)?"|(?:[^\s"]+\\)?(?:powershell|pwsh)(?:\.exe)?)'
    r'(?:\s+-(?:noprofile|nologo|noninteractive))*\s+(?:-(?:command|c)\s+)?'
    r'"?\s*(?:iex|invoke-expression)\s+\(+\s*new-object\s+(?:system\.)?net\.webclient\s*'
    r'\)\s*\.\s*downloadstring\s*\(\s*[\x60"\x27]*https?://'
)


@dataclass(frozen=True, slots=True)
class ControlFact:
    role: str
    host: str
    record: str = ""
    guid: str = ""
    parent: str = ""
    session: str = ""
    parent_image: str = ""
    item: str = ""


def _configuration(host, record, fields):
    if "old value" not in fields or "new value" not in fields:
        return None
    old, new = (fields[key].strip().replace("hkey_local_machine\\", "hklm\\", 1)
                for key in ("old value", "new value"))
    before, after = _CONTROL.fullmatch(old), _CONTROL.fullmatch(new)
    if before and after and before["setting"] == after["setting"] and after["hive"] != "default":
        if before["hive"] not in {"default", after["hive"]} or before["value"] == after["value"]:
            return None
        if after["setting"] == "disablescriptscanning":
            role = "script-off" if after["value"] == "1" else "script-on"
        else:
            role = "disable-setting" if after["value"] == "1" else "recovery-or-block"
        return ControlFact(role, host, record)

    previous, current = _EXCLUSION.fullmatch(old), _EXCLUSION.fullmatch(new)
    if previous and not new:
        return ControlFact("exclusion-removed", host, record, item=previous["kind"] + "\\" + previous["item"])
    if not current or int(current["value"], 16 if current["value"].startswith("0x") else 10) != 0:
        return None
    if old and (not previous or previous["hive"] != current["hive"] or previous["kind"] != current["kind"]
                or previous["item"] == current["item"]):
        return None
    return ControlFact("exclusion-added", host, record, item=current["kind"] + "\\" + current["item"])


def _guid(value: str) -> str:
    match = _GUID.fullmatch(value)
    return match[1] if match and match[1].strip("0-") else ""


def windows_control_fact(event: Event, review_context: bool = False) -> ControlFact | None:
    if event.source != "windows" or event.timestamp is None:
        return None
    fields = event.fields
    host = fields.get("computer", "").strip().rstrip(".")
    if not host:
        return None
    provider, channel = fields.get("provider"), fields.get("channel")
    eid = event.event_id
    if provider == _DEFENDER and channel == _DEFENDER + "/operational":
        record = fields.get("eventrecordid", "")
        if not record.isascii() or not record.isdecimal() or not 0 < len(record) <= 20 or not int(record):
            return None
        if eid == "5001":
            return ControlFact("protection-off", host, record)
        if eid == "5013":
            return ControlFact("blocked", host, record)
        if eid == "5000":
            return ControlFact("recovery-or-block", host, record)
        if eid == "5007":
            return _configuration(host, record, fields)
        return None
    if channel == "system" and (
        provider == "microsoft-windows-kernel-general" and eid in {"12", "13"}
        or provider == "eventlog" and eid in {"6005", "6006"}
        or provider == "service control manager" and eid == "7045"
        and fields.get("servicename", "") in {"windefend", "microsoft defender antivirus service",
                                               "windows defender antivirus service"}
    ):
        return ControlFact("maintenance", host)
    if provider != _SYSMON or channel != _SYSMON + "/operational" or eid not in {"1", "13"}:
        return None
    guid = _guid(event.process_guid)
    if not guid:
        return None
    image = event.image.rsplit("\\", 1)[-1]
    if eid == "1":
        if image in {"powershell.exe", "pwsh.exe"} and (disable := _DISABLE.fullmatch(event.command.strip())):
            role = "script-command" if disable[1] == "disablescriptscanning" else "disable-command"
            return ControlFact(role, host, guid=guid)
        if image not in _SCRIPT_HOSTS | {"reg.exe"} or "runonce" not in event.command:
            return None
        parent = _guid(event.parent_guid)
        session = _guid(fields.get("logonguid", ""))
        if parent and session:
            return ControlFact("writer-start", host, guid=guid, parent=parent, session=session,
                               parent_image=event.parent.rsplit("\\", 1)[-1])
        return None
    if fields.get("eventtype") != "setvalue":
        return None
    target, data = event.target, fields.get("details", "").strip()
    dll = data.strip('"')
    if _DEPEND.fullmatch(target) and _DLL.fullmatch(dll):
        if not re.match(r"[a-z]:\\(?:windows|program files(?: \(x86\))?)\\", dll):
            return ControlFact("depend-write", host, guid=guid)
    if AUTORUN_TARGET.search(target) and _REMOTE_EVAL.match(data):
        return ControlFact("remote-script-autorun", host, guid=guid)
    return None


def _near(group, first, last):
    lo = bisect_left(group, first, key=lambda item: item[0].timestamp)
    hi = bisect_right(group, last, key=lambda item: item[0].timestamp)
    return group[lo:hi] if hi - lo <= 48 else ()


def _has_near(group, first, last):
    index = bisect_left(group, first, key=lambda item: item[0].timestamp)
    return index < len(group) and group[index][0].timestamp <= last


def _review_state(row, fact, detail):
    row.review_group = ("defender-state-review", fact.host, fact.record)
    row.review_role = "defender-state-review"
    row.review_signals.append(("", 64, "defender-protection-change"))
    row.review_activity = ("Microsoft Defender Antivirus", detail)
    row.review_note = (detail + ". The provider does not identify the initiating actor or reason. "
                       "Seek independent evidence before attributing a tactic.")


def _configuration_effects(roles, review_context):
    removed = defaultdict(list)
    for entry in roles.get("exclusion-removed", ()):
        removed[entry[1].item].append(entry)
    for role in ("script-off", "exclusion-added"):
        for row, fact in roles.get(role, ()):
            stamp = row.timestamp
            if any(_has_near(roles.get(key, []), stamp - 120, stamp + 120) for key in ("maintenance", "blocked")):
                continue
            if role == "script-off":
                if _has_near(roles.get("script-on", []), stamp, stamp + 120):
                    continue
                if _has_near(roles.get("script-command", []), stamp - 90, stamp + 1):
                    row.corroborated_signals.append(("TA0112", 87, "explicit-script-scan-disable-confirmed"))
                    continue
                detail = "DisableScriptScanning changed from 0 to 1 (5007)"
            else:
                if _has_near(removed.get(fact.item, []), stamp, stamp + 120):
                    continue
                kind, _, item = fact.item.partition("\\")
                if kind == "paths" and item in {"%systemdrive%", "%systemdrive%\\"}:
                    row.corroborated_signals.append(("TA0112", 85, "defender-system-volume-exclusion-added"))
                    continue
                scope = {"paths": "path", "processes": "files opened by process", "extensions": "file extension"}[kind]
                detail = f"New exclusion for {scope} (5007): {item[:140]}"
            if review_context:
                _review_state(row, fact, detail)


def _group_review_context(roles):
    # Related state notifications may share a review screen, never an evidence link.
    families = (("protection-off", "disable-setting"), ("exclusion-added",), ("script-off",))
    for family in families:
        group, start, count = (), 0, 0
        seen = set()
        entries = sorted((entry for role in family for entry in roles.get(role, ())
                          if entry[0].review_role == "defender-state-review"),
                         key=lambda entry: (entry[0].timestamp, entry[1].record, entry[0].ident))
        for row, fact in entries:
            native = fact.record, row.timestamp, fact.role, fact.item
            if native in seen:
                row.review_signals.clear()
                row.review_group, row.review_role, row.review_note = (), "", ""
                row.review_activity = None
                continue
            seen.add(native)
            if not group or row.timestamp - start > 1800 or count >= 8:
                group = ("defender-state-review", fact.host, family[0], fact.record)
                start, count = row.timestamp, 0
            row.review_group = group
            count += 1


def _defender(records, review_context):
    by_host = defaultdict(lambda: defaultdict(list))
    for row, fact in records:
        by_host[fact.host][fact.role].append((row, fact))
    for roles in by_host.values():
        for group in roles.values():
            group.sort(key=lambda item: item[0].timestamp)
        for row, fact in roles.get("protection-off", ()):
            stamp = row.timestamp
            settings = _near(roles.get("disable-setting", []), stamp - 90, stamp + 5)
            commands = _near(roles.get("disable-command", []), stamp - 90, stamp + 1)
            maintenance = _has_near(roles.get("maintenance", []), stamp - 120, stamp + 120)
            recovery = any(_has_near(roles.get(key, []), stamp - 5, stamp + 120)
                           for key in ("recovery-or-block", "blocked"))
            independent = [(peer, src) for peer, src in (*settings, *commands)
                           if not src.record or src.record != fact.record]
            if independent and not maintenance and not recovery:
                row.corroborated_signals.append(("TA0112", 87, "defender-confirmed-real-time-disable"))
                for peer, src in independent:
                    if src.role == "disable-setting":
                        peer.corroborated_signals.append(("TA0112", 85, "defender-setting-confirmed-by-state"))
            elif review_context and not maintenance and not recovery:
                _review_state(row, fact, "Real-time protection disabled (5001)")
        if review_context:
            for row, fact in roles.get("disable-setting", ()):
                if row.corroborated_signals:
                    continue
                stamp = row.timestamp
                if not any(_has_near(roles.get(role, []), stamp - 120, stamp + 120)
                           for role in ("maintenance", "recovery-or-block", "blocked")):
                    _review_state(row, fact, "DisableRealtimeMonitoring changed from 0 to 1 (5007)")
        _configuration_effects(roles, review_context)
        if review_context:
            _group_review_context(roles)


def _autoruns(records):
    starts = defaultdict(list)
    effects = defaultdict(list)
    for row, fact in records:
        if fact.role == "writer-start":
            starts[fact.host, fact.guid].append((row, fact))
        else:
            effects[fact.role].append((row, fact))

    def writer(host, guid, now):
        matches = starts.get((host, guid), ())
        if len(matches) == 1 and 0 <= now - matches[0][0].timestamp <= 15:
            return matches[0]
        return None

    anchors = defaultdict(list)
    for row, fact in effects["remote-script-autorun"]:
        source = writer(fact.host, fact.guid, row.timestamp)
        if source and source[1].parent_image in _SCRIPT_HOSTS:
            origin = source[1]
            anchors[fact.host, origin.session, origin.parent].append((row, fact))
    for group in anchors.values():
        group.sort(key=lambda item: item[0].timestamp)
    for row, fact in effects["depend-write"]:
        source = writer(fact.host, fact.guid, row.timestamp)
        if not source or source[1].parent_image not in _SCRIPT_HOSTS:
            continue
        launch, origin = source
        parents = [origin.parent]
        if origin.parent_image == "cmd.exe":
            wrapper = writer(fact.host, origin.parent, launch.timestamp)
            if wrapper and wrapper[1].session == origin.session and wrapper[1].parent_image in _SCRIPT_HOSTS:
                parents.append(wrapper[1].parent)
        for parent in parents:
            nearby = _near(anchors.get((fact.host, origin.session, parent), []),
                           row.timestamp - 15, row.timestamp + 15)
            if any(peer.guid != fact.guid for _, peer in nearby):
                row.corroborated_signals.append(("TA0003", 86, "runonceex-dll-with-related-remote-script-autorun"))
                break


def refine_windows_control(records: list[tuple[Observation, ControlFact]], review_context: bool = False) -> None:
    controls, autoruns = [], []
    for entry in records:
        if entry[1].role in {"writer-start", "depend-write", "remote-script-autorun"}:
            autoruns.append(entry)
        else:
            controls.append(entry)
    _defender(controls, review_context)
    _autoruns(autoruns)

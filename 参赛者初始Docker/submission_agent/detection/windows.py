"""Recover Windows evidence corroborated by separate audit sources."""

from collections import defaultdict
import re

from ..correlation import host, image, number, sessions, same_account, timestamp
from ..scoring import HIGH_CONFIDENCE, MINIMUM_EVIDENCE


SERVICE_HOSTS = {"svchost.exe", "services.exe", "wmiprvse.exe", "wsmprovhost.exe", "taskeng.exe"}
_BATCH_INVOCATION = re.compile(r'(?:^|\s)/c\s+.*?\.(?:bat|cmd)(?=["\s]|$)', re.I)
_RUN_KEY = re.compile(r"/microsoft/windows/currentversion/(?:run|runonce|runonceex)(?:/|$)")
REGISTRY_READ_ACTIONS = {"QUERY", "READ", "OPEN", "CLOSE"}


def registry_change(event):
    fields = event.raw
    key, action = fields.get("RegistryKey"), fields.get("action")
    if not key:
        return False
    if action in ("ADD", "REMOVE"):
        return True
    if action == "EDIT":
        value, data = fields.get("RegistryValue"), fields.get("RegistryData")
        return bool((value and data) or ((value or data) and _RUN_KEY.search(image(key))))
    return False


def mark_repeated_service_jobs(candidates, event_by_id):
    groups = defaultdict(list)
    for candidate in candidates:
        event = event_by_id[candidate["physical_id"]]
        parent = image(event.raw.get("ParentImage")).rsplit("/", 1)[-1]
        program = image(event.raw.get("Image")).rsplit("/", 1)[-1]
        if (event.event_type == "process" and program == "cmd.exe" and parent in SERVICE_HOSTS
                and event.command_line and _BATCH_INVOCATION.search(event.command_line)
                and (machine := host(event))):
            groups[(parent, event.command_line.strip())].append((machine, candidate))
    for records in groups.values():
        hosts = len({machine for machine, _ in records})
        if hosts < 3:
            continue
        for _, candidate in records:
            candidate["repeated_service_job"] = {"hosts": hosts, "records": len(records)}


def _artifact_key(event):
    fields = event.raw
    path = image(fields.get("FilePath") or fields.get("ImageLoaded") or fields.get("TargetFilename"))
    origin = image(fields.get("Image"))
    pid = number(fields.get("ProcessId"))
    event_id, obj, action = fields.get("EventID"), fields.get("object"), fields.get("action")
    if event_id == 7 or (obj == "MODULE" and action == "LOAD"):
        kind = "load"
    elif event_id == 11 or (obj == "FILE" and action in ("CREATE", "WRITE")):
        kind = "write"
    else:
        return None
    if path and pid and origin:
        return host(event), pid, origin, kind, path
    return None


def enrich_windows(events, event_by_id, candidates, index, confirmed, add):
    """Keep corroborating observations for Windows processes already tied to artifacts."""
    if not confirmed:
        return
    artifact_refs = defaultdict(list)
    for candidate in tuple(candidates.values()):
        event = event_by_id[candidate["physical_id"]]
        if candidate["score"] < MINIMUM_EVIDENCE or confirmed.isdisjoint(candidate["evidence_ids"]):
            continue
        if event.event_type == "session":
            when = timestamp(event)
            if when is None:
                continue
            for key in sessions(event):
                if key[1] != "LogonId":
                    continue
                for peer in index.session[key]:
                    if ((peer.raw.get("EventID") == 4624 or peer.raw.get("action") == "LOGIN")
                            and peer.raw.get("Outcome") in (None, "success")
                            and peer.raw.get("SourceType") != event.raw.get("SourceType")
                            and same_account(event, peer) and (at := timestamp(peer)) is not None
                            and abs(at - when) <= 2):
                        add(event, HIGH_CONFIDENCE, "session_correlation", "登录会话得到另一审计来源确认",
                            action=candidate["action_id"], evidence=[peer])
                        add(peer, HIGH_CONFIDENCE, "session_correlation",
                            "已获文件关联佐证的 Windows 进程对应同账户同时间的登录审计",
                            action=candidate["action_id"], evidence=[event])
        elif candidate["source"] == "artifact_correlation" and (key := _artifact_key(event)):
            artifact_refs[key].append((event, candidate))

    if not artifact_refs:
        return
    matches = defaultdict(list)
    for event in events:
        if (event.raw.get("SourceType") in ("ecar", "sysmon")
                and (event.event_type in ("module", "file") or event.raw.get("EventID") in (7, 11))
                and (key := _artifact_key(event)) in artifact_refs):
            matches[key].append(event)
    for key, refs in artifact_refs.items():
        for event, candidate in refs:
            at = timestamp(event)
            if at is None:
                continue
            for peer in matches[key]:
                if (peer.raw.get("SourceType") == event.raw.get("SourceType")
                        or (peer_at := timestamp(peer)) is None or abs(peer_at - at) > 2):
                    continue
                add(event, HIGH_CONFIDENCE, "artifact_correlation",
                    "已获佐证的 Windows 文件活动在另一来源有同时间记录",
                    action=candidate["action_id"], evidence=[peer])
                add(peer, HIGH_CONFIDENCE, "artifact_correlation",
                    "已获佐证的 Windows 文件活动在另一来源有同时间记录",
                    action=candidate["action_id"], evidence=[event])

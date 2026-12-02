"""Recover Windows evidence corroborated by separate audit sources."""

from bisect import bisect_left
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


def correlate_windows_object_access(events, index, candidates, add):
    """Find object access and connection evidence and trace them back to their process instances."""
    files, flows = defaultdict(list), defaultdict(list)
    seeds = {pid for pid, candidate in candidates.items() if candidate["score"] >= 0.65}
    for event in events:
        raw = event.raw
        event_id = raw.get("EventID")
        if raw.get("SourceType") != "windows_security" or event_id not in (4663, 5156):
            continue
        if event_id == 4663 and (not raw.get("FilePath") or not (number(raw.get("AccessMask")) or 0) & 7):
            continue
        if event_id == 5156 and (not event.dst_ip or raw.get("Direction") in ("%%14592", "Inbound")):
            continue
        owner = index.owner(event, 120)
        if owner is None:
            continue
        (files if event_id == 4663 else flows)[owner.physical_id].append((event, owner))
    linked_connections = set()
    for pid, observations in files.items():
        by_kind = defaultdict(list)
        owner = observations[0][1]
        for event, _ in observations:
            path = image(event.raw["FilePath"])
            mask = number(event.raw["AccessMask"])
            suffix = path.rsplit(".", 1)[-1]
            if mask & 6 and suffix in {"exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "zip", "7z"}:
                kind = "write-artifact"
            elif mask & 1 and suffix in {"pdf", "doc", "docx", "xls", "xlsx", "zip", "7z"}:
                kind = "read-data"
            else:
                continue
            by_kind[kind].append((path, event))
        linked_flows = flows.get(pid, ())
        owner_image = image(owner.raw.get("Image"))
        user_location = bool(re.search(r"/(?:users/[^/]+/(?:downloads|desktop|appdata)|windows/temp)/", owner_image))
        ordered_flows = sorted(((timestamp(event), event) for event, _ in linked_flows),
                               key=lambda row: (row[0], row[1].physical_id))
        flow_times = [at for at, _ in ordered_flows]
        for kind, objects in by_kind.items():
            evidence = sorted(objects, key=lambda row: (row[1].timestamp, row[1].physical_id))
            representatives = []
            next_distinct = [None] * len(evidence)
            for i in range(len(evidence) - 2, -1, -1):
                next_distinct[i] = evidence[i+1][1] if evidence[i][0] != evidence[i+1][0] else next_distinct[i+1]
            for (_, primary), companion in zip(evidence, next_distinct):
                at = timestamp(primary)
                if companion is not None and timestamp(companion) - at > 30:
                    companion = None
                offset = bisect_left(flow_times, at)
                nearest = ordered_flows[max(0, offset-1):offset+1]
                nearby = min((event for when, event in nearest if abs(when - at) <= 30),
                             key=lambda event: (abs(timestamp(event) - at), event.physical_id), default=None)
                if pid not in seeds and not (user_location and nearby):
                    continue
                if companion is None and nearby is None:
                    continue
                strength = (bool(companion and nearby), bool(companion),
                            -abs(timestamp(nearby) - at) if nearby else 0)
                representatives.append((strength, primary, companion, nearby))
            if not representatives:
                continue
            _, primary, companion, nearby = max(representatives, key=lambda row: row[0])
            peers = [owner, *(event for event in (companion, nearby) if event is not None)]
            score = 0.73 if companion and nearby else 0.71
            add(primary, score, "windows_object_access", "文件访问与同一进程实例的其他活动相互印证",
                action=f"windows-object:{pid}:{kind}", evidence=peers)
            if nearby:
                linked_connections.add(pid)
                add(nearby, 0.71, "windows_object_access", "同一进程实例的相邻网络连接",
                    action=f"windows-object:{pid}:connection", evidence=[owner, primary])
    for pid, connections in flows.items():
        if pid in linked_connections or pid not in seeds:
            continue
        event, owner = min(connections, key=lambda row: (row[0].timestamp, row[0].physical_id))
        add(event, 0.69, "windows_object_access", "可疑进程实例建立了出站连接",
            action=f"windows-object:{pid}:connection", evidence=[owner])

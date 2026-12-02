"""Sample recorded behavior when local detection yields little evidence."""

from ..correlation import PROCESS_LIFECYCLE, EvidenceIndex, host, image, number, process_identity
from ..detection.linux_audit import web_behavior
from ..detection.windows import registry_change
from ..detection.zeek_connections import connection_behavior
from ..scoring import CORRELATION_SECONDS

_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe"}


def exploration_candidates(events, known_ids, limit=12):
    """Choose a bounded sample across logging sources, hosts and time windows."""
    windows = {}
    for event in events:
        if event.physical_id in known_ids:
            continue
        raw = event.raw
        source = raw.get("SourceType")
        if event.event_type == "registry" and not registry_change(event):
            continue
        if event.event_type == "tls" and raw.get("established") and not raw.get("server_name"):
            priority = 3
        elif event.event_type in ("process_access", "module", "registry", "shell") or raw.get("EventID") in (7, 10, 11, 13):
            priority = 2
        elif raw.get("AuditType") in ("EXECVE", "USER_LOGIN", "USER_START") or (
                raw.get("EventID") == 4663 and raw.get("FilePath")):
            priority = 1
        elif (event.command_line or raw.get("Request") or raw.get("query")
              or event.dst_ip or (event.event_type == "session" and raw.get("Outcome"))):
            priority = 1
        else:
            continue
        machine = host(event) or raw.get("Sensor") or event.filepath
        hour = (event.timestamp or "")[:13]
        behavior = event.event_type if event.event_type in ("shell", "registry", "process") else ""
        if raw.get("ZeekType") == "conn" and raw.get("service") in ("ssh", "ssl"):
            behavior = "connection"
            volume = max(number(raw.get("orig_bytes")) or 0, number(raw.get("resp_bytes")) or 0)
            priority = 3 if volume >= 1024 * 1024 else priority
            key = (source, machine, behavior, hour, connection_behavior(event))
        elif behavior == "process" and source == "sysmon":
            priority = 3 if event.parent_process_key and event.command_line and image(raw.get("Image")).rsplit("/", 1)[-1] in _SHELLS else 1
            window = (event.timestamp or "")[:16]
            key = (source, machine, behavior, window, process_identity(event))
        elif event.event_type == "web" and (request := web_behavior(event)):
            behavior = "web"
            key = (source, machine, behavior, (event.timestamp or "")[:16], raw.get("SourceIp"), request)
        elif raw.get("AuditType"):
            behavior = raw["AuditType"]
            key = (source, machine, behavior, (event.timestamp or "")[:16],
                   raw.get("AuditSession"), raw.get("Image") or raw.get("AuditCommand"))
        elif raw.get("SessionType") == "authentication":
            behavior = "authentication"
            key = (source, machine, behavior, (event.timestamp or "")[:16],
                   raw.get("Outcome"), raw.get("SourceIp"))
        elif raw.get("EventID") == 4663:
            behavior = "file"
            key = (source, machine, behavior, (event.timestamp or "")[:16], raw.get("ProcessId"))
        else:
            key = (source, machine, behavior, hour)
        rank = (-priority, event.filepath, event.linenumber)
        if key not in windows or rank < windows[key][0]:
            windows[key] = rank, event

    by_source = {}
    for key, item in sorted(windows.items(), key=lambda entry: entry[1][0]):
        by_source.setdefault((key[0], key[2]), []).append(item[1])
    # Round-robin across sources so that verbose endpoint logs cannot fill the sample.
    candidates = []
    activities = []
    process_starts = []
    for offset in range(limit):
        for records in by_source.values():
            if offset >= len(records) or len(candidates) == limit:
                continue
            event = records[offset]
            pid = event.physical_id
            candidates.append({
                "candidate_id": pid, "physical_id": pid, "action_id": f"exploration:{pid}",
                "score": 0.0, "source": "exploration", "tactics": [], "selected": False,
                "evidence_ids": [pid], "evidence_location": (event.filepath, event.linenumber),
                "reasons": ["从未进入本地候选池的日志中抽取的行为记录"],
            })
            if event.event_type in ("shell", "registry"):
                if key := process_identity(event):
                    activities.append((key, event, candidates[-1]))
            if event.event_type == "process" and event.raw.get("SourceType") == "sysmon":
                executable = image(event.raw.get("Image")).rsplit("/", 1)[-1]
                command = image(event.command_line).strip().strip('"').rsplit("/", 1)[-1]
                if executable in _SHELLS and command in ("", executable, executable.removesuffix(".exe")):
                    candidates[-1]["needs_context"] = True
                if event.parent_process_key and (machine := host(event)):
                    key = machine, event.parent_process_key.rsplit(":", 1)[-1].lower()
                    process_starts.append((key, event, candidates[-1]))
        if len(candidates) == limit or not any(len(records) > offset + 1 for records in by_source.values()):
            break
    if activities or process_starts:
        wanted = {key for key, _, _ in activities + process_starts}
        lifecycles = EvidenceIndex(event for event in events if event.event_type in PROCESS_LIFECYCLE
                                   and process_identity(event) in wanted)
        for _, event, candidate in activities:
            if owner := lifecycles.owner(event, CORRELATION_SECONDS):
                candidate["evidence_ids"].append(owner.physical_id)
        for _, event, candidate in process_starts:
            if parent := lifecycles.parent_process(event, CORRELATION_SECONDS):
                candidate["evidence_ids"].append(parent.physical_id)
    return candidates

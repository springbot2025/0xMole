"""Findings and evidence selection for one loaded scenario."""
from __future__ import annotations

from collections import Counter, defaultdict
from ipaddress import ip_address
from pathlib import Path
import re

from ..correlation import EvidenceIndex, host, image, process_identity, same_account, sessions, timestamp
from ..domain import Event
from ..scoring import HIGH_CONFIDENCE, MINIMUM_EVIDENCE, CORRELATION_SECONDS, select_candidates
from .linux import linux_process_exit, linux_tls_anchor, local_launch_peers
from .rarity import rarity_seeds
from .windows import enrich_windows

_LOCAL_PATHS = ("/usr/local/bin/", "/usr/local/sbin/", "/tmp/", "/var/tmp/", "/dev/shm/")
# Minimum score a candidate needs before structural correlation expands from it.
# Any candidate at or above this may seed structural correlation; expansion from sub-threshold seeds
# is capped just below the selection threshold (see add()).
SEED_THRESHOLD = 0.60
_SHELLS = {"bash", "sh", "dash", "zsh", "fish", "ksh"}
_INTERPRETERS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe"}
# Positive DLL basenames from Sigma 4fc0deee-0057-4998-ab31-d24e46e0aba4,
# Nasreddine Bencherchali (Nextron Systems), licensed under DRL-1.1.txt.
# https://github.com/wagga40/Zircolite/blob/ebfc85bb5fdff500081ce693760a7a5f9b46b609/rules/rules_windows_sysmon.json
_SYSTEM_DLLS = frozenset(Path(__file__).with_name("system_dlls.txt").read_text().splitlines())


def _sideload_evidence(event):
    if event.event_type != "module" and event.raw.get("EventID") != 7:
        return False
    module = image(event.raw.get("FilePath") or event.raw.get("ImageLoaded"))
    directory, _, name = module.rpartition("/")
    return (name in _SYSTEM_DLLS and re.match(r"^[a-z]:/", module) is not None
            and directory == image(event.raw.get("Image")).rpartition("/")[0]
            and not re.match(r"^[a-z]:/windows/(system32|syswow64|winsxs|systemtemp|sychpe32)/", module))


_RULES = {
    "78567729-ccc2-4cbb-9f67-04b4c0983c01": (0.65, "TA0002"),
    "78567729-ccc2-4cbb-9f67-04b4c0983c02": (0.71, "TA0006"),
    "78567729-ccc2-4cbb-9f67-04b4c0983c03": (0.85, "TA0005"),
    "78567729-ccc2-4cbb-9f67-04b4c0983c04": (0.65, "TA0002"),
    "78567729-ccc2-4cbb-9f67-04b4c0983c05": (0.65, "TA0002"),
}


def _windows_context(event):
    program, parent = image(event.raw.get("Image")), image(event.raw.get("ParentImage"))
    if program.endswith(".exe") and any(part in program for part in ("/downloads/", "/appdata/local/temp/", "/windows/temp/")):
        return "download"
    if (program.rsplit("/", 1)[-1] in _INTERPRETERS and parent.rsplit("/", 1)[-1] in
            {"svchost.exe", "services.exe", "wmiprvse.exe", "wsmprovhost.exe", "taskeng.exe"}):
        return "service_shell"
    return None


def _powershell(event):
    if event.event_type != "process" or not event.command_line:
        return None
    if image(event.raw.get("Image")).rsplit("/", 1)[-1] not in {"powershell.exe", "pwsh.exe"}:
        return None
    command = event.command_line.lower()
    if re.search(r"(?:^|\s)-encodedcommand(?:\s|$)", command):
        return "PowerShell 使用编码命令"
    if "downloadstring(" in command:
        return "PowerShell 将远程内容读取到内存"
    return None


def _process_shape(event):
    return host(event), image(event.raw.get("Image")), image(event.raw.get("ParentImage"))


def _public_address(value):
    try:
        return ip_address(value).is_global
    except ValueError:
        return False


def analyze(events: list[Event], hits: list[dict], *, correlate=True, coverage=True, threshold=MINIMUM_EVIDENCE,
            fixed_rules=True, rarity=True) -> dict:
    event_by_id = {event.physical_id: event for event in events}
    candidates = {}

    def add(event, score, source, reason, *, tactics=(), action=None, evidence=(), seed_score=None):
        pid = event.physical_id
        if action is None:
            action = f"execute:{host(event)}:{event.process_key or pid}"
        # Records expanded from a seed below the selection threshold stay below it too: they are
        # kept in the pool with their correlation facts for review, never submitted on their own.
        if seed_score is not None and seed_score < threshold:
            score = min(score, threshold - 0.01)
        c = candidates.setdefault(pid, {"candidate_id": pid, "physical_id": pid, "score": score,
                                        "source": source, "tactics": [], "evidence_ids": [pid],
                                        "reasons": [], "action_id": action})
        if score > c["score"]:
            c["score"], c["action_id"] = score, action
        c["tactics"] = sorted(set(c["tactics"]).union(tactics))
        c["evidence_ids"] = list(dict.fromkeys((*c["evidence_ids"], *(e.physical_id for e in evidence))))
        c["reasons"].append(reason)

    for hit in hits:
        event = event_by_id.get(hit.get("physical_id"))
        if event is None:
            raise ValueError("Zircolite returned an ID outside the scenario index")
        score, tactic = _RULES.get(hit["rule_id"], (0.62, None))
        if not fixed_rules:
            score, tactic = 0.62, None
        add(event, score, "zircolite", f"Sigma {hit['rule_id']}: {hit['title']}",
            tactics=[tactic] if tactic else hit["tactics"])

    shapes = Counter(_process_shape(e) for e in events if e.event_type == "process")
    # Images that are rare on their host: the scenario-relative replacement for a hard-coded
    # "unusual directory" list, so tooling dropped in any directory still counts as rare.
    host_images = Counter()
    for e in events:
        if e.event_type == "process" and host(e):
            host_images[host(e), image(e.raw.get("Image")).rsplit("/", 1)[-1]] += 1
    ps_seeds = set()
    interactive = []
    local = []
    for event in events:
        if event.event_type != "process":
            continue
        shape = _process_shape(event)
        if fixed_rules and (reason := _powershell(event)):
            ps_seeds.add(event.physical_id)
            if event.physical_id not in candidates:
                add(event, 0.62, "python_supplement", reason, tactics=["TA0002"])
        if fixed_rules and event.physical_id not in candidates and (kind := _windows_context(event)):
            add(event, 0.65, "python_supplement", f"Windows 进程来源：{kind}", tactics=["TA0002"])
        if shape[2].rsplit("/", 1)[-1] in _SHELLS and shape[1].startswith("/") and shapes[shape] <= 2:
            interactive.append(event)
            rare = host_images[host(event), shape[1].rsplit("/", 1)[-1]] <= 3
            if (rare or shape[1].startswith(_LOCAL_PATHS)) and event.parent_process_key:
                local.append(event)
                if fixed_rules and event.physical_id not in candidates:
                    add(event, 0.65, "python_supplement", "交互 shell 启动少见的本地程序", tactics=["TA0002"])

    if rarity:
        # Scenario-relative seeds: they do not depend on any value tuned on a training set.
        index = EvidenceIndex(events)
        for pid, marks in rarity_seeds(events, index).items():
            event = event_by_id[pid]
            for score, reason, tactic in marks:
                add(event, score, "rarity", reason, tactics=[tactic] if tactic else ())

    if correlate:
        for pid, peer in local_launch_peers(local).items():
            add(event_by_id[pid], 0.83, "process_correlation", "同一账户和 shell 在一小时内启动同目录的多种少见本地程序",
                tactics=["TA0002"], evidence=[peer])
        _correlate(events, event_by_id, candidates, ps_seeds, interactive, {e.physical_id for e in local}, add, threshold)
    result = sorted(candidates.values(), key=lambda c: c["physical_id"])
    for c in result:
        event = event_by_id[c["physical_id"]]
        c["evidence_location"] = (event.filepath, event.linenumber)
        source = event.raw.get("SourceType")
        c["cross_source"] = bool(source) and any(
            linked_source != source
            for pid in c["evidence_ids"]
            if (linked_source := event_by_id[pid].raw.get("SourceType"))
        )
        if c["source"] == "artifact_correlation" and c["score"] >= threshold and _sideload_evidence(event):
            c["tactics"] = sorted(set(c["tactics"]) | {"TA0005"})
            c["reasons"].append("非系统目录中的同目录系统 DLL 加载（Sigma：Nasreddine Bencherchali, Nextron Systems）")
    prediction, selection = select_candidates(result, threshold=threshold, coverage=coverage)
    actions = defaultdict(list)
    for c in result:
        actions[c["action_id"]].append(c["physical_id"])
    return {"prediction": prediction,
            "actions": [{"action_id": key, "physical_ids": ids, "reason": "同一具体行为的物理记录"}
                        for key, ids in sorted(actions.items())],
            "candidates": result, "selection": selection}


def _correlate(events, event_by_id, candidates, ps_seeds, interactive, local_ids, add, threshold=MINIMUM_EVIDENCE):
    index = EvidenceIndex(events)
    windows = _windows_artifacts(events, event_by_id, candidates, index, add, threshold)
    endpoint_flows = [e for e in events if e.event_type == "network" and e.hostname and e.dst_ip]
    destinations = Counter((host(e), e.dst_ip) for e in endpoint_flows)
    for event in endpoint_flows:
        owner = index.owner(event, CORRELATION_SECONDS)
        if owner is None:
            continue
        key = f"network:{host(event)}:{process_identity(owner) or owner.physical_id}:{event.dst_ip}:{event.raw.get('DestinationPort', '')}"
        if owner.physical_id in ps_seeds:
            add(owner, 0.93, "process_correlation", "编码命令或远程内容读取得到同一进程网络活动佐证",
                tactics=["TA0002"], evidence=[event])
            add(event, 0.77, "process_correlation", "在进程生命周期内观测到同一进程的网络活动",
                action=key, evidence=[owner])
        if destinations[host(event), event.dst_ip] > 2 or not _public_address(event.dst_ip):
            continue
        related = index.network_group(event)
        tls = next((e for e in related if e.event_type == "tls" and not e.raw.get("server_name")
                    and e.raw.get("established")), None)
        cert = next((e for e in related if e.event_type == "certificate" and e.raw.get("host_cert")
                     and e.raw.get("certificate.subject") == e.raw.get("certificate.issuer")
                     and e.raw.get("certificate.subject", "").lower() == f"cn={event.dst_ip}"), None)
        if not tls or not cert:
            continue
        add(event, 0.94, "network_correlation", "少见公网目的地，经五元组和时间对齐到无 SNI 的自签名 TLS",
            tactics=["TA0011"], action=key, evidence=[owner, tls, cert])
        add(owner, 0.90, "network_correlation", "进程身份与经 Zeek 交叉验证的异常连接一致",
            tactics=["TA0011"], evidence=[event, tls])
        if local_ids and (ancestor := linux_tls_anchor(owner, index, local_ids)) and ancestor is not owner:
            add(ancestor, HIGH_CONFIDENCE, "network_correlation", "少见本地程序的子进程发起已验证的异常 TLS 连接",
                tactics=["TA0002"], evidence=[owner, event])
        for e in related:
            add(e, HIGH_CONFIDENCE, "network_correlation", "Zeek 同连接 UID 或证书 FUID 引用",
                tactics=["TA0011"], action=key + ":zeek", evidence=[event, tls, cert])

    children = defaultdict(list)
    for event in interactive:
        if event.parent_process_key:
            children[host(event), event.parent_process_key.rsplit(":", 1)[-1].lower()].append(event)
    for c in list(candidates.values()):
        if c["score"] < SEED_THRESHOLD:
            continue
        seed = event_by_id[c["physical_id"]]
        start = timestamp(seed)
        if seed.event_type != "process" or start is None:
            continue
        action = c["action_id"]
        linux = image(seed.raw.get("Image")).startswith("/")
        if not linux and (identity := process_identity(seed)):
            later = [(t, e) for e in index.process[identity] if e is not seed
                     and e.event_type in ("process", "process_exit") and (t := timestamp(e)) is not None and t > start]
            _, end = min(later, default=(None, None), key=lambda item: (item[0], item[1].physical_id))
            if end and end.event_type != "process_exit":
                end = None
            if end:
                end_action = f"{action}:exit"
                peers = index.same_process_records(end, "process_exit")
                matched = bool(peers) and seed.physical_id in windows
                add(end, HIGH_CONFIDENCE if matched else 0.79, "process_correlation",
                    "相同进程实例的退出事件", action=end_action,
                    tactics=c["tactics"], evidence=[seed, *peers], seed_score=None if matched else c["score"])
                for related in peers:
                    add(related, HIGH_CONFIDENCE if matched else 0.77, "process_correlation", "同主机 PID、镜像与时间的退出佐证",
                        action=end_action, evidence=[end, seed], seed_score=None if matched else c["score"])
        # A login or parent is context for a confirmed seed. It does not seed expansion itself.
        login = _related_login(seed, index, start)
        if login:
            session_action = f"session:{host(login)}:{login.physical_id}"
            add(login, 0.82, "session_correlation", "主机和会话标识一致，且登录先于可疑进程", seed_score=c["score"],
                action=session_action, evidence=[seed])
            user = login.raw.get("User")
            auth_time = timestamp(login)
            if linux:
                for auth in index.auth.get((host(login), user), ()):
                    ecar, syslog = (auth, login) if login.raw.get("SourceType") == "syslog" else (login, auth)
                    if (ecar.raw.get("SourceType") == "ecar" and ecar.raw.get("action") == "LOGIN"
                            and ecar.raw.get("Outcome") in (None, "success")
                            and syslog.raw.get("SourceType") == "syslog" and syslog.raw.get("SessionType") == "open"
                            and (not syslog.raw.get("SessionId") or not ecar.raw.get("SessionId")
                                 or str(syslog.raw["SessionId"]) == str(ecar.raw["SessionId"]))
                            and (t := timestamp(auth)) is not None and abs(t - auth_time) <= 5):
                        # Two sources agreeing on a logon is strong, but only when the seed process is itself
                        # above the selection threshold; otherwise the logon is still just context.
                        confirmed = c["score"] >= threshold
                        cap = None if confirmed else c["score"]
                        add(login, HIGH_CONFIDENCE, "session_correlation", "会话登录得到另一审计来源确认",
                            action=session_action, evidence=[seed, auth], seed_score=cap)
                        add(auth, HIGH_CONFIDENCE, "session_correlation", "同主机同账户的跨源登录佐证",
                            action=session_action, evidence=[login, seed], seed_score=cap)
        if not linux:
            continue
        child = seed
        for _ in range(3):
            if not child.parent_process_key:
                break
            key = host(child), child.parent_process_key.rsplit(":", 1)[-1].lower()
            parents = [e for e in index.process[key] if e.event_type == "process"
                       and same_account(e, child) and (t := timestamp(e)) is not None
                       and t <= timestamp(child) and start - t <= 6 * 3600]
            if len(parents) != 1:
                break
            parent = parents[0]
            add(parent, 0.76, "process_correlation", "可疑进程的有标识父进程", evidence=[seed], seed_score=c["score"])
            if child is seed:
                for sibling in children[key]:
                    if sibling is not seed and same_account(seed, sibling) and (t := timestamp(sibling)) is not None and abs(t - start) <= 120:
                        add(sibling, 0.76, "process_correlation", "同一 shell 的邻近少见进程", seed_score=c["score"],
                            tactics=["TA0002"], evidence=[seed, parent])
            child = parent
    for c in tuple(candidates.values()):
        if c["score"] >= MINIMUM_EVIDENCE and (end := linux_process_exit(event_by_id[c["physical_id"]], index)):
            add(end, 0.79, "process_correlation", "同一 Linux 进程实例的退出记录",
                action=c["action_id"] + ":exit", evidence=[event_by_id[c["physical_id"]]], seed_score=c["score"])
    enrich_windows(events, event_by_id, candidates, index, windows, add)


def _related_login(seed, index, when):
    matches = {}
    for key in sessions(seed):
        for event in index.session[key]:
            if (event.raw.get("action") != "LOGIN" and event.raw.get("EventID") != 4624
                    and event.raw.get("SessionType") != "open"):
                continue
            if event.raw.get("Outcome") not in (None, "success") or not same_account(event, seed):
                continue
            if (t := timestamp(event)) is not None and 0 <= when - t <= 6 * 3600:
                matches[event.physical_id] = (t, event)
    return max(matches.values(), default=(None, None), key=lambda pair: pair[0])[1]


def _windows_artifacts(events, event_by_id, candidates, index, add, threshold=MINIMUM_EVIDENCE):
    writes, loads = defaultdict(list), defaultdict(list)
    for event in events:
        fields = event.raw
        path = image(fields.get("FilePath") or fields.get("ImageLoaded") or fields.get("TargetFilename"))
        if not re.match(r"^[a-z]:/", path):
            continue
        if (fields.get("object") == "FILE" and fields.get("action") in ("CREATE", "WRITE")) or fields.get("EventID") == 11:
            writes[host(event), path].append(event)
        elif fields.get("object") == "MODULE" or fields.get("EventID") == 7 or (
            fields.get("object") == "FILE" and fields.get("action") == "READ"
        ):
            loads[host(event), path].append(event)

    windows = {}

    def confirm(seed, reason, evidence):
        windows[seed.physical_id] = seed
        prior = candidates.get(seed.physical_id, {}).get("score", 0.0)
        add(seed, 0.92, "artifact_correlation", reason, tactics=["TA0002"], evidence=evidence,
            seed_score=None if prior >= threshold else prior)

    for c in tuple(candidates.values()):
        seed = event_by_id[c["physical_id"]]
        if seed.event_type != "process" or _windows_context(seed) != "download" or timestamp(seed) is None:
            continue
        children = [e for e in index.by_parent.get(process_identity(seed), ())
                    if image(e.raw.get("Image")).rsplit("/", 1)[-1] in _INTERPRETERS
                    and (t := timestamp(e)) is not None and 0 <= t - timestamp(seed) <= 120]
        directory = image(seed.raw.get("Image")).rsplit("/", 1)[0]
        nearby = [
            e for e in index.process.get(process_identity(seed), ())
            if (e.event_type == "module" or (e.raw.get("EventID") == 7 and _sideload_evidence(e)))
            and image(e.raw.get("FilePath") or e.raw.get("ImageLoaded")).rsplit("/", 1)[0] == directory
            and index.owner(e) is seed
        ]
        if children or nearby:
            confirm(seed, "下载或临时目录程序启动解释器，或加载同目录模块", children + nearby)
            for child in children:
                confirm(child, "解释器由已获佐证的下载目录程序启动", [seed])

    for key in writes.keys() & loads.keys():
        for write in writes[key]:
            writer = index.owner(write)
            if not writer or _windows_context(writer) != "service_shell":
                continue
            when = timestamp(write)
            for loaded in loads[key]:
                t = timestamp(loaded)
                reader = index.owner(loaded)
                if not reader or process_identity(reader) == process_identity(writer) or t is None or not 0 <= t - when <= 1800:
                    continue
                confirm(writer, "服务启动的解释器创建了随后被另一进程使用的文件", [write, loaded])
                confirm(reader, "同一主机上使用了刚由服务解释器创建的文件", [write, loaded])
                action = f"artifact:{key[0]}:{key[1]}"
                add(write, 0.86, "artifact_correlation", "同路径写入与后续加载或读取对应", action=action + ":write",
                    evidence=[writer, loaded])
                add(loaded, 0.88, "artifact_correlation", "同路径加载或读取对应先前写入", action=action + ":read",
                    evidence=[reader, write])

    for seed in tuple(windows.values()):
        action = candidates[seed.physical_id]["action_id"]
        for event in index.process.get(process_identity(seed), ()):
            raw = event.raw
            if raw.get("SourceType") == "sysmon":
                if _sideload_evidence(event) and index.owner(event) is seed:
                    path = image(raw.get("ImageLoaded"))
                    add(event, 0.78, "artifact_correlation", "已获佐证进程加载同目录系统 DLL", seed_score=candidates[seed.physical_id]["score"],
                        action=f"{action}:MODULE:{path}", evidence=[seed])
                elif (raw.get("EventID") == 11
                      and image(seed.raw.get("Image")).rsplit("/", 1)[-1] in _INTERPRETERS
                      and (path := image(raw.get("TargetFilename"))).endswith((".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf"))
                      and index.owner(event) is seed):
                    add(event, 0.77, "artifact_correlation", "已获文件关联佐证的解释器创建脚本", seed_score=candidates[seed.physical_id]["score"],
                        action=f"{action}:FILE:{path}", evidence=[seed])
            if raw.get("SourceType") == "ecar" and (raw.get("object") == "FILE" or raw.get("object") == "MODULE"):
                path = image(raw.get("FilePath"))
                if path and index.owner(event) is seed:
                    add(event, 0.77, "artifact_correlation", "已获佐证进程的文件或模块活动", seed_score=candidates[seed.physical_id]["score"],
                        action=f"{action}:{raw['object']}:{path}", evidence=[seed])
        for child in index.by_parent.get(process_identity(seed), ()):
            if (image(child.raw.get("Image")).rsplit("/", 1)[-1] in _INTERPRETERS
                    and (t := timestamp(child)) is not None and 0 <= t - timestamp(seed) <= CORRELATION_SECONDS):
                add(child, 0.83, "process_correlation", "已获佐证进程启动的后续解释器", seed_score=candidates[seed.physical_id]["score"],
                    tactics=["TA0002"], evidence=[seed])
                windows[child.physical_id] = child
    for seed in windows.values():
        peers = index.same_process_records(seed, "process")
        if peers:
            action = candidates[seed.physical_id]["action_id"]
            add(seed, HIGH_CONFIDENCE, "process_correlation", "已确认进程的启动得到另一审计来源确认",
                tactics=["TA0002"], action=action, evidence=peers)
            for peer in peers:
                add(peer, HIGH_CONFIDENCE, "process_correlation", "同主机同 PID、镜像和时间的进程启动",
                    tactics=["TA0002"], action=action, evidence=[seed])
    return set(windows)

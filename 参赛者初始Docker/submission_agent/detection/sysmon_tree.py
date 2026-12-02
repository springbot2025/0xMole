"""Find interpreter trees corroborated by executable file creation."""

from collections import defaultdict
from ipaddress import ip_address
import re

from ..correlation import host, image, number, process_identity, timestamp


_SCRIPT_HOSTS = {"cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe"}
_REMOTE_SESSION_HOSTS = {"sshd.exe", "sshd-session.exe", "wsmprovhost.exe"}
_EXECUTABLE_SUFFIXES = (".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf")


def find_sysmon_trees(events, index, add):
    births = {}
    writes = defaultdict(list)
    for event in events:
        raw = event.raw
        if raw.get("SourceType") != "sysmon":
            continue
        if event.event_type == "process":
            if key := process_identity(event):
                births[key] = event
        elif raw.get("EventID") in (11, 29) and image(raw.get("TargetFilename")).endswith(_EXECUTABLE_SUFFIXES):
            if owner := index.owner(event, 120):
                writes[owner.physical_id].append(event)

    for seed in births.values():
        if (image(seed.raw.get("Image")).rsplit("/", 1)[-1] not in _SCRIPT_HOSTS
                or image(seed.raw.get("ParentImage")).rsplit("/", 1)[-1] not in _REMOTE_SESSION_HOSTS
                or not seed.command_line or (start := timestamp(seed)) is None):
            continue
        tree = {seed.physical_id: seed}
        layer = [seed]
        for _ in range(3):
            layer = [child for parent in layer for child in index.by_parent.get(process_identity(parent), ())
                     if child.raw.get("SourceType") == "sysmon" and child.physical_id not in tree
                     and (when := timestamp(child)) is not None and (began := timestamp(parent)) is not None
                     and began <= when <= start + 120]
            tree.update((child.physical_id, child) for child in layer)
            if not layer:
                break
        payload = next(((process, artifact) for process in tree.values()
                        for artifact in writes.get(process.physical_id, ()) if timestamp(artifact) <= start + 120), None)
        if payload is None or len(tree) == 1:
            continue
        writer, artifact = payload
        for event in tree.values():
            add(event, 0.78, "sysmon_tree", "远程会话启动的解释器进程树在两分钟内创建了可执行文件或脚本",
                action=f"sysmon-execution:{event.physical_id}", evidence=[artifact, seed] if event is not seed else [artifact],
                tactics=["TA0002"] if event is seed else [])
        add(artifact, 0.77, "sysmon_tree", "已确认属于解释器进程树的可执行文件或脚本创建",
            action=f"sysmon-artifact:{host(artifact)}:{image(artifact.raw.get('TargetFilename'))}", evidence=[writer, seed])
        for event in tree.values():
            for related in index.process.get(process_identity(event), ()):
                if (related.raw.get("SourceType") == "sysmon" and related.raw.get("EventID") in (3, 22)
                        and index.owner(related, 120) is event):
                    add(related, 0.72, "sysmon_tree", "同一进程实例的连接或 DNS 查询",
                        action=f"sysmon-network:{related.physical_id}", evidence=[event, artifact])


_USER_STAGING = re.compile(r"/(?:users/[^/]+/(?:downloads|appdata/local/temp)|windows/temp)/")


def find_windows_process_connections(events, index, add):
    """Find unusual interactive launches corroborated by a child shell and outbound flow."""
    for start in events:
        raw = start.raw
        if start.event_type != "process" or raw.get("SourceType") != "sysmon":
            continue
        path = image(raw.get("Image"))
        parent = image(raw.get("ParentImage")).rsplit("/", 1)[-1]
        staged = _USER_STAGING.search(path) and path.endswith((".exe", ".scr", ".com"))
        interactive_screen_saver = path.endswith(".scr") and "/programdata/" in path and parent == "explorer.exe"
        if not (staged or interactive_screen_saver):
            continue
        identity, began = process_identity(start), timestamp(start)
        if identity is None or began is None:
            continue
        children = [child for child in index.by_parent.get(identity, ())
                    if (when := timestamp(child)) is not None and 0 <= when - began <= 120
                    and image(child.raw.get("Image")).rsplit("/", 1)[-1] in _SCRIPT_HOSTS]
        if not children:
            continue
        connections = []
        for flow in index.process.get(identity, ()):
            if (flow.event_type != "network" or flow.raw.get("EventID") != 3
                    or str(flow.raw.get("Initiated", "")).lower() in ("false", "0")
                    or number(flow.raw.get("DestinationPort")) in (None, 0, 53, 80, 443)
                    or index.owner(flow, 120) is not start):
                continue
            try:
                address = ip_address(flow.dst_ip)
            except ValueError:
                continue
            if not (address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified):
                connections.append(flow)
        if not connections:
            continue
        child = min(children, key=lambda item: (item.timestamp, item.physical_id))
        flow = min(connections, key=lambda item: (item.timestamp, item.physical_id))
        action = f"windows-launch-connection:{start.physical_id}"
        add(start, 0.83, "windows_launch_connection", "非典型位置启动的程序创建了解释器，且同一进程实例发起了出站连接",
            tactics=["TA0002"], action=action, evidence=[child, flow])
        add(flow, 0.79, "windows_launch_connection", "连接归属于同一可疑进程实例",
            action=action + ":network", evidence=[start, child])
        add(child, 0.78, "windows_launch_connection", "解释器由已关联出站连接的可疑进程启动",
            tactics=["TA0002"], action=action + ":child", evidence=[start, flow])

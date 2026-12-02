"""Find interpreter trees corroborated by executable file creation."""

from collections import defaultdict

from ..correlation import host, image, process_identity, timestamp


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

"""Scenario-relative rarity seeds.

Every signal here compares a record against the baseline of the *current* scenario
only: no host names, accounts, paths, rule IDs or thresholds tuned on one dataset.
The purpose is to produce seeds on unfamiliar data where fixed Sigma rules and
path patterns may never fire, so that structural correlation has somewhere to start.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from ipaddress import ip_address

from ..correlation import EvidenceIndex, host, image, number, timestamp


def _public(value):
    try:
        return ip_address(value).is_global
    except ValueError:
        return False


def _basename(path):
    return image(path).rsplit("/", 1)[-1]


def _resource_image(event):
    """Image or service name used by a process-start record."""
    return image(event.raw.get("Image")) or image(event.raw.get("ServiceName")) or ""


def rarity_seeds(events, index: EvidenceIndex):
    """Return {physical_id: [(score, reason, tactic)]} for records unusual within this scenario."""
    found = defaultdict(list)

    def mark(event, score, reason, tactic=None):
        if event is not None:
            found[event.physical_id].append((score, reason, tactic))

    # --- 1. Parent/child image pair never (or rarely) seen on this host --------------------------
    starts = [e for e in events if e.event_type == "process" and host(e)]
    pair_counts = Counter()
    for e in starts:
        parent = _basename(e.raw.get("ParentImage") or e.raw.get("ParentProcessName") or "")
        child = _basename(e.raw.get("Image"))
        if parent and child:
            pair_counts[host(e), parent, child] += 1
    host_total = Counter()
    for (machine, _, _), n in pair_counts.items():
        host_total[machine] += n
    # Parent images that are service / system hosts: a child from these is only interesting when rare.
    service_hosts = {"services.exe", "svchost.exe", "wmiprvse.exe", "wsmprovhost.exe", "taskeng.exe",
                     "winlogon.exe", "explorer.exe", "systemd", "init", "cron", "sshd"}
    interpreters = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                    "rundll32.exe", "regsvr32.exe", "installutil.exe", "certutil.exe", "bitsadmin.exe",
                    "bash", "sh", "python", "python3", "perl", "nc", "ncat", "curl", "wget", "socat"}
    for e in starts:
        machine = host(e)
        parent = _basename(e.raw.get("ParentImage") or e.raw.get("ParentProcessName") or "")
        child = _basename(e.raw.get("Image"))
        if not (parent and child) or host_total[machine] < 20:
            continue
        n = pair_counts[machine, parent, child]
        if n > max(1, host_total[machine] * 0.002):
            continue
        # Only rare pairs that *end* in an interpreter matter; rare GUI helpers are ordinary.
        if child in interpreters and parent not in {"explorer.exe"}:
            mark(e, 0.66, f"本场景中罕见的父子进程组合（{parent} → {child}，共 {n} 次）", "TA0002")

    # --- 2. Image never before run by this account on this host -------------------------------
    by_account = defaultdict(Counter)
    host_images = defaultdict(Counter)
    for e in starts:
        user = e.raw.get("User") or e.raw.get("UserSid")
        if _resource_image(e):
            host_images[host(e)][_basename(_resource_image(e))] += 1
        if user and user != "-" and _resource_image(e):
            by_account[host(e), str(user).lower()][_basename(_resource_image(e))] += 1
    for e in starts:
        user = e.raw.get("User") or e.raw.get("UserSid")
        img = _basename(_resource_image(e))
        key = (host(e), str(user).lower()) if user and user != "-" else None
        if not key or not img:
            continue
        history = by_account[key]
        if sum(history.values()) < 30 or history[img] > 2:
            continue
        if img in {"bash", "sh", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe",
                   "svchost.exe", "rundll32.exe", "WerFault.exe", "taskhostw.exe", "sihost.exe", "runtimebroker.exe",
                   "compattelrunner.exe", "searchindexer.exe", "smartscreen.exe", "dllhost.exe", "wmiprvse.exe"}:
            continue
        # Updaters and tray apps run once per logon; require the image to be new to the *host*, not only the account.
        if host_images[key[0]][img] > 3:
            continue
        mark(e, 0.66, f"镜像 {img} 在本主机上罕见（共 {host_images[key[0]][img]} 次），由账户 {user} 启动", "TA0002")

    # --- 3. Connection to an external destination no other host in the scenario uses ----------------
    flows = [e for e in events if e.event_type == "network" and host(e) and e.dst_ip]
    dest_hosts = defaultdict(set)          # dst ip -> set of source hosts
    dest_counts = Counter()
    for e in flows:
        dest_hosts[e.dst_ip].add(host(e))
        dest_counts[host(e), e.dst_ip, e.raw.get("DestinationPort")] += 1
    for e in flows:
        machine = host(e)
        port = e.raw.get("DestinationPort")
        if not _public(e.dst_ip) or dest_counts[machine, e.dst_ip, port] > 2:
            continue
        # Vendor update / telemetry endpoints are reached by many hosts; a public IP that only this
        # one host ever touched is the exception, whatever the dataset is.
        if len(dest_hosts[e.dst_ip]) > 1:
            continue
        mark(e, 0.70, f"仅本主机连接过的外部地址 {e.dst_ip}:{port}", "TA0011")
        owner = index.owner(e, 900)
        if owner is not None:
            mark(owner, 0.72, "发起了仅本主机出现的外部连接的进程", "TA0011")

    # --- 4. File written once and then executed / loaded within 30 minutes ---------------------
    writes = defaultdict(list)
    uses = defaultdict(list)   # (host, path) -> [process/module events using that path]
    for e in events:
        machine = host(e)
        if not machine:
            continue
        if e.event_type == "file" and (e.raw.get("action") in ("CREATE", "WRITE") or e.raw.get("EventID") == 11):
            path = image(e.raw.get("FilePath") or e.raw.get("TargetFilename"))
            if path:
                writes[machine, path].append(e)
        elif e.event_type in ("process", "module"):
            path = image(e.raw.get("Image") or e.raw.get("ImageLoaded"))
            if path and path.rsplit("/", 1)[-1] not in ("", "-"):
                uses[machine, path].append(e)
    for (machine, path), ws in writes.items():
        if len(ws) != 1 or len(uses.get((machine, path), ())) < 1:
            continue
        write = ws[0]
        when = timestamp(write)
        writer = index.owner(write, 600)
        if when is None or writer is None:
            continue
        for e in uses[machine, path]:
            if (t := timestamp(e)) is None or not 0 < t - when <= 1800:
                continue
            reader = index.owner(e, 600) if e.event_type == "module" else e
            if reader is None or image(reader.raw.get("Image")) == image(writer.raw.get("Image")):
                continue
            mark(write, 0.72, "仅写入一次、随后被另一进程执行的文件的写入记录", None)
            mark(e, 0.74, "执行或加载了 30 分钟内刚写入且此前不存在的文件", "TA0005" if e.event_type == "module" else "TA0002")
            mark(writer, 0.68, "创建了随后被另一进程执行的文件的进程", None)

    # --- 5. Logon from a source never seen for this account ----------------------------------
    logons = [e for e in events if e.event_type == "session"]
    src_counts = Counter((host(e), str(e.raw.get("User", "")).lower(), e.raw.get("SourceIp") or e.raw.get("IpAddress"))
                         for e in logons if e.raw.get("SourceIp") or e.raw.get("IpAddress"))
    for e in logons:
        src = e.raw.get("SourceIp") or e.raw.get("IpAddress")
        if not src or str(e.raw.get("User", "")).lower().endswith(("$", "system", "local service", "network service")):
            continue
        key = (host(e), str(e.raw.get("User", "")).lower(), src)
        if sum(n for (h, u, _), n in src_counts.items() if h == key[0] and u == key[1]) < 5 or src_counts[key] > 1:
            continue
        if src.startswith(("127.", "::1")) or src == host(e):
            continue
        mark(e, 0.68, f"账户 {e.raw.get('User')} 首次从 {src} 登录", "TA0008")

    return found

"""Scenario-relative rarity seeds.

Every signal compares a record against the baseline of the *current* scenario only. No host
names, accounts, paths, rule IDs or thresholds tuned on a training dataset are used, so the
seeds still fire on unfamiliar data where fixed Sigma rules and path patterns may not.
Seeds are low-confidence: they widen the candidate pool that the model reviews, they do not
reach the prediction on their own.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from ipaddress import ip_address

from ..correlation import EvidenceIndex, host, image, timestamp

INTERPRETERS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "rundll32.exe", "regsvr32.exe", "installutil.exe", "certutil.exe", "bitsadmin.exe",
                "bash", "sh", "python", "python3", "perl", "nc", "ncat", "curl", "wget", "socat"}
# Images every Windows / Linux host runs constantly; rare appearances of these mean nothing.
COMMON_IMAGES = {"bash", "sh", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe",
                 "svchost.exe", "rundll32.exe", "WerFault.exe", "taskhostw.exe", "sihost.exe",
                 "runtimebroker.exe", "compattelrunner.exe", "searchindexer.exe", "smartscreen.exe",
                 "dllhost.exe", "wmiprvse.exe", "systemd", "init", "cron", "sshd", "login"}


def _public(value):
    try:
        return ip_address(value).is_global
    except ValueError:
        return False


def _basename(path):
    return image(path).rsplit("/", 1)[-1]


def _image(event):
    return image(event.raw.get("Image"))


def process_pair(event):
    """Normalized (host, parent basename, child basename) for process starts."""
    if event.event_type != "process":
        return None
    machine = host(event)
    parent = _basename(event.raw.get("ParentImage") or event.raw.get("ParentProcessName") or "")
    child = _basename(_image(event))
    return (machine, parent, child) if machine and parent and child else None


def rarity_seeds(events, index: EvidenceIndex):
    """Return {physical_id: [(vote, reason, tactic)]} for records unusual within this scenario."""
    found = defaultdict(list)

    def mark(event, _score, reason, tactic=None, vote="rarity"):
        # Signature keeps a score slot for readability; the vote itself is what counts.
        if event is not None:
            found[event.physical_id].append((vote, reason, tactic, None))

    starts = [e for e in events if e.event_type == "process" and host(e) and _image(e)]
    if not starts:
        return found

    # --- 1. Image rare on its host, launched from an interactive shell or service host -----------------
    host_images = defaultdict(Counter)
    members = defaultdict(list)
    for e in starts:
        host_images[host(e)][_basename(_image(e))] += 1
        if pair := process_pair(e):
            members[pair].append(e)
    # --- 0. Parent->child edge rarely seen on this host --------------------------------------------
    for key, rows in members.items():
        if (n := len(rows)) <= 3:
            for e in rows:
                mark(e, None, f"{key[0]} 上罕见父子关系 {key[1]} → {key[2]}（共 {n} 次）", "TA0002")
    for e in starts:
        machine = host(e)
        name = _basename(_image(e))
        n = host_images[machine][name]
        if name in COMMON_IMAGES or n > 3:
            continue
        parent = _basename(e.raw.get("ParentImage") or e.raw.get("ParentProcessName") or "")
        user = e.raw.get("User") or e.raw.get("UserSid") or "?"
        # Scheduled maintenance: system tools launched by systemd/cron as root on every host.
        if parent in {"systemd", "init", "cron", "crond", "run-parts", "anacron", "systemd-tmpfiles"} and str(user).lower() in ("root", "system", "0"):
            continue
        if name in INTERPRETERS:
            mark(e, 0.68, f"本主机罕见的解释器进程 {name}（共 {n} 次），父进程 {parent}，账户 {user}", "TA0002")
        elif parent in INTERPRETERS or parent in {"systemd", "init", "cron"}:
            mark(e, 0.67, f"本主机罕见的程序 {name}（共 {n} 次），由 {parent} 启动，账户 {user}", "TA0002" if name.endswith((".exe", ".sh", ".py", ".pl")) else None)
        else:
            mark(e, 0.66, f"本主机罕见的程序 {name}（共 {n} 次），父进程 {parent}，账户 {user}")

    # --- 2. Several distinct rare programs from one shell session ------------------------------------
    groups = defaultdict(list)
    for e in starts:
        when = timestamp(e)
        parent = _basename(e.raw.get("ParentImage") or e.raw.get("ParentProcessName") or "")
        if when is not None and e.parent_process_key and parent in {"bash", "sh", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh.exe"}:
            groups[host(e), e.parent_process_key].append((when, _basename(_image(e)), e))
    for group in groups.values():
        names = {name for _, name, _ in group}
        rare = [row for row in group if host_images[host(row[2])][row[1]] <= 3]
        if len(names) >= 2 and len(rare) >= 2:
            for when, name, e in rare:
                mark(e, 0.72, f"同一 shell 会话内连续启动 {len(names)} 种不同程序，其中 {name} 在本主机仅出现 {host_images[host(e)][name]} 次", "TA0002")

    # --- 3. External destination that only this host in the scenario ever contacts ------------------
    flows = [e for e in events if e.event_type == "network" and host(e) and e.dst_ip]
    dest_hosts = defaultdict(set)
    dest_counts = Counter()
    for e in flows:
        dest_hosts[e.dst_ip].add(host(e))
        dest_counts[host(e), e.dst_ip, e.raw.get("DestinationPort")] += 1
    for e in flows:
        port = e.raw.get("DestinationPort")
        if not _public(e.dst_ip) or dest_counts[host(e), e.dst_ip, port] > 2 or len(dest_hosts[e.dst_ip]) > 1:
            continue
        mark(e, 0.70, f"仅本主机连接过的外部地址 {e.dst_ip}:{port}", "TA0011", vote="net_rarity")
        if (owner := index.owner(e, 900)) is not None and _basename(_image(owner)) in INTERPRETERS | {name for name in host_images[host(owner)] if host_images[host(owner)][name] <= 3}:
            mark(owner, 0.74, f"本主机罕见程序 {_basename(_image(owner))} 发起了仅本主机出现的外部连接", "TA0011")

    # --- 4. File written once and executed / loaded by another process within 30 minutes --------------
    writes, uses = defaultdict(list), defaultdict(list)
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
            if path:
                uses[machine, path].append(e)
    for (machine, path), ws in writes.items():
        if len(ws) != 1:
            continue
        write = ws[0]
        when, writer = timestamp(write), index.owner(write, 600)
        if when is None or writer is None:
            continue
        for e in uses.get((machine, path), ()):
            if (t := timestamp(e)) is None or not 0 < t - when <= 1800:
                continue
            reader = index.owner(e, 600) if e.event_type == "module" else e
            if reader is None or image(reader.raw.get("Image")) == image(writer.raw.get("Image")):
                continue
            mark(e, 0.73, f"执行或加载了 30 分钟内刚写入且此前不存在的文件 {_basename(path)}（由 {(_basename(_image(writer)))} 写入）",
                 "TA0005" if e.event_type == "module" else "TA0002")
            mark(writer, 0.69, f"创建了随后被 {(_basename(_image(reader)))} 执行的文件 {_basename(path)}")

    # --- 5. Interactive logon from a source never seen for this account ------------------------------
    logons = [e for e in events if e.event_type == "session"]
    src_counts = Counter((host(e), str(e.raw.get("User", "")).lower(), e.raw.get("SourceIp") or e.raw.get("IpAddress")) for e in logons)
    account_sources = defaultdict(set)
    for (machine, user, src), n in src_counts.items():
        if src:
            account_sources[machine, user].add(src)
    for e in logons:
        src = e.raw.get("SourceIp") or e.raw.get("IpAddress")
        user = str(e.raw.get("User", "")).lower()
        if not src or src.startswith(("127.", "::1")) or user.endswith(("$", "system", "local service", "network service")):
            continue
        if len(account_sources[host(e), user]) > 1 or src_counts[host(e), user, src] > 1:
            continue
        if e.raw.get("LogonType") in (3, 4, 5, "3", "4", "5") or e.raw.get("SessionType") in ("open", "ssh"):
            mark(e, 0.68, f"账户 {e.raw.get('User')} 首次从 {src} 交互登录", "TA0008")

    return found

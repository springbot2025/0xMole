"""Correlate Linux authentication and web access observations."""

from bisect import bisect_left
from collections import defaultdict
import re

from ..correlation import host, timestamp


def find_linux_activity(events, add):
    requests, switches, sudo, audit = (defaultdict(list) for _ in range(4))
    for event in events:
        raw = event.raw
        app = raw.get("Application")
        if event.event_type != "web" and app not in {"su", "sudo", "auditd"}:
            continue
        when = timestamp(event)
        machine = host(event)
        if when is None or not machine:
            continue
        message = raw.get("Message", "")
        if app == "su" and (match := re.fullmatch(r"Successful su for (\S+) by (www-data|apache|nginx|httpd)", message)):
            switches[machine].append((when, match[1], event))
        elif app == "sudo" and (match := re.search(r"^(\S+)\s+:.*?TTY=(\S+)\s*;.*?USER=root\s*;\s*COMMAND=(.+)$", message)):
            sudo[machine].append((when, match[1], match[2], event))
        elif app == "auditd" and raw.get("AuditType") == "USER_CMD" and raw.get("Outcome") == "success":
            terminal = raw.get("Terminal", "").removeprefix("/dev/")
            if terminal.startswith("pts/"):
                audit[machine].append((when, terminal, event))
        elif event.event_type == "web" and raw.get("StatusCode") in (200, 201, 204):
            request = raw.get("Request", "").split()
            client = raw.get("SourceIp")
            if len(request) == 3 and client:
                requests[machine, client].append((when, request[0], request[1], event))

    for machine, records in switches.items():
        for when, user, switch in records:
            followups = [(at, tty, command) for at, account, tty, command in sudo[machine]
                         if user == account and 0 <= at - when <= 120]
            if not followups:
                continue
            action = f"web-account:{switch.physical_id}"
            add(switch, 0.88, "linux_audit", "Web 服务账户切换用户后，同一主机上的该用户启动 root 命令",
                tactics=["TA0004"], action=action, evidence=[followups[0][2]])
            for at, tty, command in followups:
                add(command, 0.87, "linux_audit", "账户切换后关联到同用户的 sudo 命令",
                    tactics=["TA0002"], action=f"{action}:sudo:{command.physical_id}", evidence=[switch])
                for logged, terminal, record in audit[machine]:
                    if terminal == tty and abs(logged - at) <= 1:
                        add(record, 0.87, "linux_audit", "同主机同终端的成功命令审计",
                            tactics=["TA0002"], action=f"{action}:audit:{record.physical_id}", evidence=[command])

    for (machine, client), records in requests.items():
        if not switches[machine]:
            continue
        posts = sorted((row for row in records if row[1] == "POST"), key=lambda row: row[0])
        times = [row[0] for row in posts]
        scripts = defaultdict(list)
        for when, method, target, event in records:
            path, separator, query = target.partition("?")
            if method == "GET" and separator and query and re.search(r"/(?:upload|uploads)/.+\.(?:php|phtml)$", path, re.I):
                scripts[path].append((when, event))
        for path, calls in scripts.items():
            if len(calls) < 2:
                continue
            when, first = min(calls, key=lambda row: row[0])
            switch = next((record for at, _, record in switches[machine] if 0 <= at - when <= 3600), None)
            if switch is None:
                continue
            action = f"web-script:{machine}:{client}:{path}"
            add(first, 0.87, "web_audit", "同一客户端反复访问上传目录下的服务端脚本，且同主机随后有 Web 服务账户切换记录",
                tactics=["TA0002"], action=action, evidence=[switch])
            offset = bisect_left(times, when) - 1
            if offset >= 0 and when - times[offset] <= 10:
                post = posts[offset][3]
                add(post, 0.84, "web_audit", "同客户端成功 POST 后立即开始调用上传目录中的服务端脚本",
                    tactics=["TA0003"], action=action + ":post", evidence=[first, switch])

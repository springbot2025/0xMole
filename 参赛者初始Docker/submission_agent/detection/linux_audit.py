"""Correlate Linux authentication and web access observations."""

from bisect import bisect_left
from collections import defaultdict, deque
from pathlib import PurePosixPath
from ipaddress import ip_address
from urllib.parse import unquote
import re

from ..correlation import host, number, timestamp


def find_linux_activity(events, add):
    correlate_linux_sessions(events, add)
    correlate_web_requests(events, add)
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


def correlate_linux_sessions(events, add):
    """Pair suspicious SSH authentication with audit records from the same session."""
    authentication, operations = defaultdict(list), defaultdict(list)
    logins, audit_rows, sudo_commands = defaultdict(list), defaultdict(list), defaultdict(list)
    for event in events:
        raw = event.raw
        if raw.get("Application") not in ("sshd", "auditd"):
            continue
        machine, when = host(event), timestamp(event)
        if not machine or when is None:
            continue
        user, source = raw.get("User"), raw.get("SourceIp")
        audit_type, session = raw.get("AuditType"), raw.get("AuditSession")
        serial = raw.get("AuditTime"), raw.get("AuditSerial")
        if audit_type in ("SYSCALL", "EXECVE", "PATH") and all(serial):
            audit_rows[machine, serial].append(event)
        if raw.get("SessionType") == "authentication":
            authentication[machine, source].append((when, event))
        elif session not in (None, "0", "4294967295", "-1"):
            if audit_type in ("USER_LOGIN", "USER_START") and user and source and raw.get("Outcome") == "success":
                logins[machine, source, user].append((when, session, event))
            elif audit_type == "USER_CMD" and raw.get("Outcome") == "success":
                sudo_commands[machine, session].append((when, event))
            elif audit_type == "SYSCALL" and all(serial) and raw.get("AuditSuccess") == "yes":
                operations[machine, session].append((when, event))

    for (machine, source), records in authentication.items():
        failures = deque(maxlen=5)
        burst_seed = None
        confirmed = {}
        for when, event in sorted(records, key=lambda row: (row[0], row[1].physical_id)):
            while failures and when - failures[0][0] > 120:
                failures.popleft()
            if len(failures) < 4:
                burst_seed = None
            if event.raw.get("Outcome") == "failure":
                failures.append((when, event))
                if len(failures) == 5 and burst_seed is None:
                    burst_seed = failures[0][1]
                    add(burst_seed, 0.72, "linux_ssh", "短时间内同一来源多次 SSH 认证失败",
                        tactics=["TA0006"], action=f"ssh-fail:{burst_seed.physical_id}", evidence=[event])
                continue
            user = event.raw["User"]
            pid = number(event.raw.get("ProcessId"))
            matching = [(session, login) for at, session, login in logins[machine, source, user]
                        if abs(at - when) <= 10 and (not pid or number(login.raw.get("ProcessId")) in (None, pid))]
            corroborated = len({session for session, _ in matching}) == 1
            if len(failures) >= 5:
                seed, last = burst_seed or failures[0][1], failures[-1][1]
                add(seed, 0.79, "linux_ssh", "短时间内同源多次 SSH 认证失败后成功",
                    tactics=["TA0006"], action=f"ssh-fail:{seed.physical_id}", evidence=[last, event])
                confirmed[user] = (when, event)
                failures.clear()
                burst_seed = None
                reason = "此前反复认证失败的来源成功完成 SSH 认证"
                peer = seed
            elif corroborated and user in confirmed and when - confirmed[user][0] <= 120:
                reason = "同一来源和账号的后续 SSH 认证有独立的审计会话记录"
                peer = confirmed[user][1]
            else:
                continue
            try:
                external = ip_address(source).is_global
            except ValueError:
                external = False
            tactics = ["TA0001"] if external else []
            action = f"ssh-login:{event.physical_id}"
            if corroborated:
                session, login = min(matching, key=lambda row: (abs(timestamp(row[1]) - when), row[1].physical_id))
                add(event, 0.80, "linux_ssh", reason, tactics=tactics, action=action, evidence=[peer, login])
                add(login, 0.77, "linux_session_audit", "审计会话与异常 SSH 登录匹配",
                    tactics=tactics, action=action, evidence=[event, peer])
            else:
                add(event, 0.78, "linux_ssh", reason, tactics=tactics, action=action, evidence=[peer])
                continue
            activities = sorted(((at, item) for at, item in operations[machine, session]
                                 if 0 <= at - when <= 600), key=lambda row: (row[0], row[1].physical_id))
            _session_followups(activities, sudo_commands[machine, session], audit_rows, login, when, add)
            selected = set()
            for at, syscall in activities:
                if not 0 <= at - when <= 300:
                    continue
                records = audit_rows[machine, (syscall.raw["AuditTime"], syscall.raw["AuditSerial"])]
                execute = next((item for item in records if item.raw["AuditType"] == "EXECVE"), None)
                if execute is None:
                    continue
                command = syscall.raw.get("Image") or syscall.raw.get("AuditCommand")
                if not command or command in selected:
                    continue
                selected.add(command)
                add(execute, 0.71, "linux_session_audit", "异常 SSH 登录后的同会话执行记录",
                    action=f"ssh-execution:{event.physical_id}:{command}", evidence=[syscall, login])
                if len(selected) == 8:
                    break



_SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "fish"}
_FILE_READERS = {"cat", "head", "tail", "less", "more"}
_AUDIT_ARGUMENT = re.compile(r'(?<!\w)a[1-9]\d*="([^"]+)"')
_AUDIT_PATH = re.compile(r'(?<!\w)name="([^"]+)"')
_KEY_NAME = re.compile(r"(?:^|[._-])(?:key|private)(?:[._-]|$)", re.I)


def _session_followups(activities, sudo_commands, audit_rows, login, start, add):
    """Corroborate privilege changes and credential activity inside a confirmed session."""
    machine = host(login)
    elevated_shells = []
    requested_reads, opened_files = [], defaultdict(list)
    for at, syscall in activities:
        raw = syscall.raw
        audit_user = raw.get("AuditUserId")
        terminal = (raw.get("Terminal") or "").removeprefix("/dev/")
        if (raw.get("AuditEffectiveUid") != "0" or audit_user in (None, "0", "4294967295", "-1")
                or not re.fullmatch(r"pts/?\d+", terminal)):
            continue
        records = audit_rows[machine, (raw["AuditTime"], raw["AuditSerial"])]
        execute = next((item for item in records if item.raw["AuditType"] == "EXECVE"), None)
        program = PurePosixPath(raw.get("Image") or "").name
        if execute is not None and program in _SHELLS:
            elevated_shells.append((at, syscall))
        if execute is not None and program in _FILE_READERS:
            for path in _AUDIT_ARGUMENT.findall(execute.raw.get("Message", "")):
                if path == "/etc/shadow" or (path.startswith("/") and
                    (path.endswith(".key") or (path.endswith(".pem") and _KEY_NAME.search(PurePosixPath(path).name)))):
                    requested_reads.append((at, syscall, execute, path))
        if execute is None and re.search(r"\bSYSCALL=open(?:at2?)?\b", raw.get("Message", "")):
            for item in records:
                if item.raw["AuditType"] == "PATH" and (path := _AUDIT_PATH.search(item.raw.get("Message", ""))):
                    opened_files[raw.get("ProcessId"), path[1]].append((at, item))

    for at, command in sorted(sudo_commands, key=lambda row: (row[0], row[1].physical_id)):
        raw = command.raw
        if not 0 <= at - start <= 600 or PurePosixPath(raw.get("Image") or "").name != "sudo":
            continue
        shell = PurePosixPath(raw.get("AuditRequestedCommand") or "").name.lstrip("-")
        peer = next((item for when, item in elevated_shells if shell in _SHELLS and 0 <= when - at <= 2
                     and item.raw.get("AuditUserId") == raw.get("AuditUserId")
                     and PurePosixPath(item.raw["Image"]).name == shell), None)
        if peer:
            add(command, 0.81, "linux_session_followup", "异常 SSH 会话中 sudo 成功启动了同一审计用户的 root shell",
                tactics=["TA0004"], action=f"audit-root-shell:{login.physical_id}", evidence=[peer, login])
            break

    reads = {}
    for at, syscall, execute, path in requested_reads:
        opened = next((item for when, item in opened_files[syscall.raw.get("ProcessId"), path]
                       if 0 <= when - at <= 2 and syscall.raw.get("ProcessId")), None)
        if path not in reads or (opened and reads[path][0] is None):
            reads[path] = opened, syscall, execute
    for path, (opened, syscall, execute) in reads.items():
        primary = opened or execute
        score = 0.83 if opened else 0.74
        reason = ("同一进程成功打开了命令指定的凭据文件" if opened else "提权后的审计会话执行了明确指向凭据文件的读取命令")
        add(primary, score, "linux_session_followup", reason, tactics=["TA0006"],
            action=f"audit-credential:{login.physical_id}:{path}",
            evidence=[syscall, execute if opened else login])

def web_behavior(event):
    parts = event.raw.get("Request", "").split()
    if len(parts) != 3:
        return None
    method, target, _ = parts
    path, _, query = target.partition("?")
    parameters = tuple(sorted({part.partition("=")[0] for part in query.split("&") if "=" in part}))[:8]
    return method, path, parameters


def correlate_web_requests(events, add):
    """Group atypical request syntax from the same Web client without host telemetry."""
    groups = defaultdict(list)
    for event in events:
        if event.event_type != "web" or not (behavior := web_behavior(event)):
            continue
        target = event.raw["Request"].split()[1]
        decoded = unquote(unquote(target)).lower()
        families = (
            ("traversal", "../" in decoded),
            ("markup", bool(re.search(r"<(?:script|iframe|svg)\b", decoded))),
            ("query-syntax", bool(re.search(r"\bunion\s+(?:all\s+)?select\b", decoded))),
            ("control-character", any(c in decoded for c in "\r\n\0")),
        )
        family = next((name for name, observed in families if observed), None)
        source, when = event.raw.get("SourceIp"), timestamp(event)
        if family and source and when is not None:
            groups[host(event), source, int(when // 60), family, behavior[:2]].append((when, event))
    for key, records in groups.items():
        by_request = {}
        for _, event in sorted(records, key=lambda row: (row[0], row[1].physical_id)):
            by_request.setdefault(event.raw["Request"], event)
        if len(by_request) < 2:
            continue
        evidence = list(by_request.values())
        primary = next((event for event in evidence if 200 <= event.raw["StatusCode"] < 300), evidence[0])
        peer = next(event for event in evidence if event is not primary)
        add(primary, 0.73, "web_request", "同源短时间内出现多种具有相同异常语法的请求",
            tactics=["TA0001"], action=f"web-request:{key}", evidence=[peer])

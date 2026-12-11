"""Attribute a protected-file sudo request following a web service's successful account switch."""
from collections import defaultdict
from datetime import datetime, timezone


def _offset(stamp, wall):
    date = datetime.fromtimestamp(stamp, timezone.utc)
    h, m, s = map(int, wall[2].split(":"))
    for year in (date.year, date.year - 1, date.year + 1):
        try:
            local = datetime(year, wall[0], wall[1], h, m, s, tzinfo=timezone.utc)
        except ValueError:
            continue
        delta = int(local.timestamp()) - int(stamp)
        if -12 * 3600 <= delta <= 14 * 3600 and delta % 900 == 0:
            return delta
    return None


def _shadow(command):
    return len(command) == 3 and command[1] in {"cat", "head", "tail"} and command[2] in {
        "/etc/shadow", "/etc/gshadow"}


def _hosted(cwd):
    return (".." not in cwd.split("/") and "//" not in cwd and
            any(cwd == root or cwd.startswith(root + "/") for root in
                ("/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html")))


def _seconds(wall):
    h, m, s = map(int, wall[2].split(":"))
    return h * 3600 + m * 60 + s


def refine_shadow_requests(records):
    """Keep exact actions. A named sudo request and a file open are distinct events."""
    subjects, starts, commands, boundaries = (defaultdict(list) for _ in range(4))
    for row, fact in records:
        if fact.stream:
            subjects[fact.host, fact.stream, fact.user].append((row, fact))
        elif fact.role == "USER_START":
            starts[fact.host, fact.pid].append((row, fact))
            boundaries[fact.host, fact.tty].append(fact.stamp)
        elif fact.role == "terminal-boundary":
            boundaries[fact.host, fact.tty].append(fact.stamp)
        elif fact.role == "sudo-cmd" and _shadow(fact.command):
            commands[fact.host, fact.tty, fact.command].append((row, fact))
    for (host, _, user), observations in subjects.items():
        if not 3 <= len(observations) <= 1024:
            continue
        origins = [(r, f) for r, f in observations if f.role == "su-success"]
        if len(origins) != 1 or user in {"root", "nobody"}:
            continue
        root, origin = origins[0]
        confirmations = [(r, f) for r, f in observations if f.role == "su-pam"
                         and f.pid == origin.pid and f.wall == origin.wall]
        if len(confirmations) != 1 or confirmations[0][1].uid in {"", "0", "4294967295"}:
            continue
        pam_row, pam = confirmations[0]
        kernel = starts[host, origin.pid]
        tty, offset, native_start = "", None, None
        if kernel:
            if len(kernel) != 1:
                continue
            native_row, native_start = kernel[0]
            offset = _offset(native_start.stamp, origin.wall)
            if (offset is None or native_start.user != user or native_start.uid != pam.uid
                    or native_start.boot != origin.stream[-1]):
                continue
            tty = native_start.tty
        source_ttys = [f for _, f in observations if f.role == "su-tty" and f.pid == origin.pid]
        if source_ttys:
            if len(source_ttys) != 1 or source_ttys[0].wall != origin.wall or source_ttys[0].origin != origin.origin:
                continue
            if tty and tty != source_ttys[0].tty:
                continue
            tty = source_ttys[0].tty
        start = _seconds(origin.wall)
        closed = [f for _, f in observations if f.role == "su-closed" and f.pid == origin.pid]
        inquiries = [(r, f) for r, f in observations if f.role == "sudo-auth" and f.command[1:] == ("list",)]
        for request_row, request in observations:
            if request.role != "sudo-auth" or not _shadow(request.command) or not _hosted(request.command[0]):
                continue
            end = _seconds(request.wall)
            if not 0 < end - start <= 90 or (tty and tty != request.tty):
                continue
            if any(start <= _seconds(f.wall) <= end for f in closed):
                continue
            if sum(f.role == "sudo-auth" and f.command == request.command and f.tty == request.tty
                   and f.wall == request.wall for _, f in observations) != 1:
                continue
            probes = [(r, f) for r, f in inquiries if f.tty == request.tty and f.command[0] == request.command[0]
                      and start <= _seconds(f.wall) < end and end - _seconds(f.wall) <= 30]
            natives = []
            if native_start:
                absolute = int(native_start.stamp) + end - start
                if any(native_start.stamp < b < absolute + 1 for b in boundaries[host, request.tty]):
                    continue
                natives = [(r, f) for r, f in commands[host, request.tty, request.command]
                           if int(f.stamp) == absolute and f.boot == native_start.boot]
                if len(natives) > 1 or natives and request.pid and natives[0][1].pid != request.pid:
                    continue
            if not natives and len(probes) != 1:
                continue
            evidence = [root, pam_row, request_row]
            if native_start:
                evidence.append(native_row)
            evidence.extend(r for r, _ in natives)
            evidence.extend(r for r, _ in probes)
            for row in evidence:
                reason = ("TA0004", 87, "web-service-account-switch-followed-by-privileged-shadow-request")
                if reason not in row.corroborated_signals:
                    row.corroborated_signals.append(reason)

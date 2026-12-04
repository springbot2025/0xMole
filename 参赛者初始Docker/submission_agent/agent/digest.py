"""Compress one scenario into reviewer-readable text without any attack knowledge.

Only the structural question matters here: which records carry "who ran what, where, when" and are
worth a reader's attention. Nothing in this module knows about attack techniques.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime

from ..correlation import host, image, number, timestamp

# Pure platform noise: processes whose only purpose is to host other code or run maintenance.
# Keeping them in a digest hides everything else; they are never reported as attacker tooling on
# their own, and their children still appear with the parent name in the line.
SYSTEM_PROCESSES = {
    "svchost.exe", "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "lsass.exe",
    "services.exe", "explorer.exe", "dwm.exe", "runtimebroker.exe", "taskhostw.exe", "conhost.exe",
    "sihost.exe", "ctfmon.exe", "fontdrvhost.exe", "spoolsv.exe", "wmiadapt.exe", "unsecapp.exe",
    "systemd", "systemd-journald", "systemd-logind", "systemd-resolved", "systemd-timesyncd",
    "dbus-daemon", "cron", "crond", "rsyslogd", "sshd", "agetty", "init", "kthreadd", "kworker",
    "migration", "rcu_sched", "watchdog", "auditd", "polkitd", "NetworkManager", "tuned", "atd",
    "systemd-udevd", "systemd-tmpfiles", "run-parts", "snapd", "packagekitd", "irqbalance", "chronyd",
    "lvmetad", "udisksd", "accounts-daemon", "gdm", "gnome-shell", "cupsd", "cups-browsed", "avahi-daemon",
    "rtkit-daemon", "colord", "upowerd", "wpa_supplicant", "dhclient", "ModemManager", "boltd",
    "kernel", "ksoftirqd", "scsi_eh", "jbd2", "kauditd", "cmd.exe", "powershell.exe",
    "wmiprvse.exe", "dllhost.exe", "microsoft.monitoringagent.exe", "monagent64.exe",
    "senseir.exe", "msmpeng.exe", "nissens.exe", "sensece.exe", "mssense.exe", "healthy.exe",
    "omsagent", "omiagent", "waagent", "walinuxagent", "python3 -m azure", "oracle.jit", "grep", "sed", "awk",
    "cat", "ls", "which", "env", "hostname", "date", "test", "echo", "printf", "sleep", "cp", "mkdir", "rm",
    "chmod", "chown", "mv", "ln", "touch", "find", "xargs", "head", "tail", "wc", "sort", "uniq", "tr",
    "tee", "true", "false", "id", "uname", "whoami", "basename", "dirname", "readlink", "stat", "df", "du",
    "ps", "kill", "mount", "umount", "sync", "sudo", "su", "ntpd", "chrony", "sshd-session", "sshd-auth",
}

_SHELLS = {"pwsh.exe"}
_TRIVIAL_SHELL = re.compile(r"^(\S+\s+)?(-?bash|-?sh|/bin/(ba)?sh|cmd\.exe /d /s /c \"\"\S+\S*\"\")\s*$")
INTERPRETERS = {"python", "python3", "python2", "perl", "ruby", "node", "php", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32"}


def _basename(value):
    return image(value).rsplit("/", 1)[-1]


def _field(e, *names, default=""):
    raw = e.raw
    for n in names:
        if n in raw and raw[n] not in (None, ""):
            return raw[n]
    props = raw.get("properties") or {}
    for n in names:
        if n in props and props[n] not in (None, ""):
            return props[n]
    return default


def _user(e):
    return str(_field(e, "User", "user", "principal", "TargetUserName", "SubjectUserName", "account", default="?"))


def _image(e):
    return image(_field(e, "Image", "image", "image_path", "ImagePath", "NewProcessName", "exe", default=""))


def _parent(e):
    return image(_field(e, "ParentImage", "parent_image", "ParentProcessName", "parent_exe", default=""))


def _cmd(e):
    return " ".join(str(_field(e, "CommandLine", "command_line", "cmdline", "command", "properties.CommandLine", default="")).split())


def _time(e):
    t = timestamp(e)
    return datetime.utcfromtimestamp(t).strftime("%m-%d %H:%M:%S") if t else "??"


def _interesting(e):
    """Keep records that describe an executable, script or non-trivial shell activity."""
    name = _basename(_image(e))
    if not name:
        return False
    if name in INTERPRETERS or name in _SHELLS:
        # Shells and interpreters only matter for what they were told to do.
        cmd = _cmd(e)
        return bool(cmd) and not _TRIVIAL_SHELL.match(cmd)
    return name not in SYSTEM_PROCESSES


def _key(e):
    """Process instance key: host + pid + start time, so parents and children can be linked."""
    pid = number(e.raw.get("ProcessId")) or number(e.raw.get("pid"))
    t = timestamp(e)
    return (host(e), pid, int(t) if t else 0) if pid is not None else None


def _pid_of(e):
    return number(e.raw.get("ProcessId")) or number(e.raw.get("pid"))


def _ppid_of(e):
    return number(e.raw.get("ParentProcessId")) or number(e.raw.get("ppid"))


def _same_instance(a, b):
    return host(a) == host(b) and _pid_of(a) == _pid_of(b) and abs((timestamp(a) or 0) - (timestamp(b) or 0)) <= 2


def _session_key(e):
    """Group records that belong to one process instance: host, pid and the image path."""
    return (host(e), _pid_of(e), _image(e))


def _lines(events):
    """Build per-host activity lines keyed by (parent, process, command-line shape).

    Identical activity is reported once with a count. A process is always kept when something
    happened around it (children, files, network, non-zero exit), however common its name, because
    the context is what distinguishes tooling from the platform. Pure platform noise is dropped.
    """
    processes = {}
    for e in events:
        if e.event_type == "process":
            processes[(host(e), _pid_of(e), int(timestamp(e) or 0))] = e
    process_list = sorted(processes.values(), key=lambda e: timestamp(e) or 0)
    by_host_pid = defaultdict(list)
    for e in process_list:
        by_host_pid[(host(e), _pid_of(e))].append(e)

    kids = defaultdict(list)
    exits = defaultdict(list)
    side = defaultdict(list)
    for e in events:
        k = (host(e), _pid_of(e), int(timestamp(e) or 0))
        if e.event_type == "process" and (ppid := _ppid_of(e)) is not None:
            # Attach to the newest process with that pid started before this one.
            cands = [p for p in by_host_pid.get((host(e), ppid), ()) if (timestamp(p) or 0) <= (timestamp(e) or 0)]
            if cands:
                p = max(cands, key=lambda p: timestamp(p) or 0)
                kids[(host(p), _pid_of(p), int(timestamp(p) or 0))].append(e)
        elif e.event_type == "process_exit":
            # Match exit to the process with same pid and image started shortly before.
            cands = [p for p in by_host_pid.get((host(e), _pid_of(e)), ()) if _image(p) == _image(e) and (timestamp(p) or 0) <= (timestamp(e) or 0)]
            if cands:
                p = max(cands, key=lambda p: timestamp(p) or 0)
                exits[(host(p), _pid_of(p), int(timestamp(p) or 0))].append(e)
        elif e.event_type in ("file", "network", "module", "process_access"):
            cands = [p for p in by_host_pid.get((host(e), _pid_of(e)), ()) if (timestamp(p) or 0) <= (timestamp(e) or 0)]
            if cands:
                p = max(cands, key=lambda p: timestamp(p) or 0)
                side[(host(p), _pid_of(p), int(timestamp(p) or 0))].append(e)

    def find_parent(e):
        ppid = _ppid_of(e)
        if ppid is None:
            return None
        cands = [p for p in by_host_pid.get((host(e), ppid), ()) if (timestamp(p) or 0) <= (timestamp(e) or 0)]
        return max(cands, key=lambda p: timestamp(p) or 0) if cands else None

    per_host = defaultdict(lambda: defaultdict(list))  # host -> shape -> [(time, pid, line)]
    for e in process_list:
        k = (host(e), _pid_of(e), int(timestamp(e) or 0))
        name = _basename(_image(e))
        if not name:
            continue
        cmd = _cmd(e)
        parent = find_parent(e)
        pname = _basename(_image(parent)) if parent is not None else _basename(_parent(e))
        context = []
        for c in kids.get(k, [])[:5]:
            cname = _basename(_image(c))
            ccmd = _cmd(c)
            context.append(f"child:{cname}" + (f"({ccmd[:80]})" if ccmd and cname in _SHELLS | INTERPRETERS else ""))
        for x in exits.get(k, [])[:1]:
            context.append(f"exit({_field(x, 'Status', 'ExitCode', default='')})")
        for s_ in side.get(k, [])[:5]:
            if s_.event_type == "file":
                context.append(f"file:{_basename(_field(s_, 'TargetFilename', 'file_path', 'TargetObject', default=''))}")
            elif s_.event_type == "network":
                context.append(f"net:{_field(s_, 'DestinationIp', 'dst_ip', 'DestinationHostname', 'QueryName', default='?')}:{_field(s_, 'DestinationPort', 'dst_port', default='')}")
            elif s_.event_type == "process_access":
                context.append(f"access:{_basename(_field(s_, 'TargetImage', 'target_image', default='?'))}")
            else:
                context.append(f"module:{_basename(_field(s_, 'ImageLoaded', 'image_loaded', 'file_path', default=''))}")
        trivial = name in SYSTEM_PROCESSES and not context and (not cmd or name not in _SHELLS | INTERPRETERS)
        shell_only = name in _SHELLS and not cmd
        if trivial or shell_only:
            continue
        ports = tuple(sorted({c.split(":")[-1] for c in context if c.startswith("net:")}))
        shape = (pname, name, _user(e), ports, tuple(sorted(set(c.split("(")[0] for c in context if not c.startswith("net:")))))
        line_body = f"user={_user(e)} {pname} -> {name}"
        if cmd:
            line_body += f" | {cmd[:200]}"
        if context:
            line_body += f" | {' ; '.join(context)}"
        per_host[host(e)][shape].append((timestamp(e) or 0, e.physical_id, line_body))

    out = []
    for machine, shapes in sorted(per_host.items()):
        rows = []
        for shape, items in shapes.items():
            items.sort()
            first_t, first_pid, body = items[0]
            ids = [pid for _, pid, _ in items]
            when = datetime.utcfromtimestamp(first_t).strftime("%m-%d %H:%M:%S")
            span = ""
            if len(items) > 1:
                last = datetime.utcfromtimestamp(items[-1][0]).strftime("%m-%d %H:%M")
                span = f"x{len(items)} until {last} "
            # Keep up to 3 distinct command lines so the reader sees the variation, not every instance.
            seen_cmds, examples = set(), []
            for _, pid, b in items:
                c = b.split(" | ")[1] if " | " in b else ""
                if c and c not in seen_cmds:
                    seen_cmds.add(c); examples.append((pid, c))
                if len(examples) >= 3:
                    break
            idstr = first_pid[-12:] if len(ids) == 1 else f"{first_pid[-12:]}+{len(ids) - 1}"
            body0 = items[0][2].split(" | ")[0]
            ctx = items[0][2].split(" | ")[-1] if " | " in items[0][2] else ""
            body = body0 + (f" | cmds: {' || '.join(c[:90] for _, c in examples)}" if examples else "") + (f" | {ctx}" if ctx and ctx not in body0 else "")
            rows.append((first_t, f"{idstr} {when} {span}{body}"))
        rows.sort()
        out.append(f"## host {machine} ({len(rows)} distinct activities)")
        out.extend(r[1] for r in rows)
    return out


def _shape_cmd(cmd):
    """Collapse a command line to its shape so identical activity collapses into one line."""
    if not cmd:
        return ""
    tokens = cmd.replace('"', "").split()
    head = " ".join(tokens[:3])
    if len(cmd) > 60:
        head += "…"
    return head


def digest(events, max_chars=240_000):
    """Return (text, stats). Text is bounded so one scenario fits a few model calls."""
    lines = _lines(events)
    text = "\n".join(lines)
    stats = {"kept": len(lines), "chars": len(text), "hosts": len({l.split("]")[0] for l in lines if l.startswith("##")}),
             "truncated": len(text) > max_chars}
    if len(text) > max_chars:
        text = text[:max_chars]
    return text, stats


def chunk(text, max_chars=70_000):
    """Split on host boundaries when possible so each chunk stays coherent."""
    chunks, current, size = [], [], 0
    for line in text.split("\n"):
        if size + len(line) + 1 > max_chars and current:
            chunks.append("\n".join(current))
            current, size = [], 0
        current.append(line)
        size += len(line) + 1
    if current:
        chunks.append("\n".join(current))
    return chunks

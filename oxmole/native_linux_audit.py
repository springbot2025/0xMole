"""Attribute native audit evidence to a verified syscall transaction and its original record IDs."""

from collections import OrderedDict, defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath
import re

from .audit_context import AUDIT_LOG, RFC5424
from .event import SYSLOG_5424_HOST
from .linux_audit_fallback import AuditOperationReview, ReviewPath
from .linux_service_execution import ServiceExecution
from .linux_boot_script import BootScriptExecution, script_unit
from .linux_terminal_discovery import TerminalDiscovery
from . import linux_startup_audit as startup
from .linux_transfer_audit import CLIENTS, CONNECTORS, TRANSFERS, dns_query_episodes, socket_peer, transfer_request, transfer_verdict


HEADER = re.compile(r"^(?:node=([A-Za-z0-9_.-]{1,253})\s+)?type=(SYSCALL|EXECVE|PROCTITLE|PATH|SOCKADDR|CWD)\s+"
                    r"msg=audit\((\d{9,11})\.(\d{1,9}):(\d{1,16})\):\s+(.+)$")
FIELD = re.compile(r'(?:^|\s)([A-Za-z_][A-Za-z0-9_]*(?:\[\d+\])?)=(?:"([^"\r\n]*)"|(\S+))')
HEX = re.compile(r"(?:[0-9A-Fa-f]{2})+")
HOST = re.compile(r"[a-z0-9][a-z0-9_.-]{0,252}")
BOOT = re.compile(r"[a-f0-9]{32}")
CALLS = {
    "c000003e": {"59": "exec", "322": "exec", "2": "open", "257": "openat", "85": "creat",
                 "82": "rename", "264": "rename", "316": "rename", "56": "fork", "57": "fork", "58": "fork",
                 "87": "unlink", "263": "unlinkat", "90": "chmod", "268": "fchmodat", "42": "connect",
                 "88": "symlink", "266": "symlink-dirfd", "188": "metadata-set"},
    "40000003": {"11": "exec", "358": "exec", "5": "open", "295": "openat", "8": "creat",
                 "38": "rename", "302": "rename", "353": "rename", "2": "fork", "120": "fork", "190": "fork",
                 "10": "unlink", "301": "unlinkat", "15": "chmod", "306": "fchmodat", "362": "connect",
                 "83": "symlink", "304": "symlink-dirfd", "226": "metadata-set"},
    "c00000b7": {"221": "exec", "281": "exec", "56": "openat", "38": "rename", "276": "rename", "220": "fork",
                 "35": "unlinkat", "53": "fchmodat", "203": "connect", "36": "symlink-dirfd", "5": "metadata-set"},
}
MAX_SOURCES, MAX_GROUPS, MAX_PARTS, MAX_ACTIONS = 64, 128, 32, 256
VOLATILE = ("/tmp/", "/var/tmp/", "/dev/shm/")
FILE_READERS = {"cat", "head", "tail", "cp", "unshadow"}
COMPRESSORS = {"gzip", "bzip2", "xz"}
SHELLS = {"sh", "dash", "bash"}
SHELL_TOOLS = {"ps", "tar", "sed", "rm"} | FILE_READERS | COMPRESSORS | SHELLS | CLIENTS
NORMAL_BINS = {"/bin", "/usr/bin"}
STARTUP = ("/etc/init.d/", "/etc/profile.d/", "/etc/cron.daily/", "/etc/cron.hourly/",
           "/etc/cron.weekly/", "/etc/cron.monthly/", "/usr/lib/systemd/system-generators/")
INSTALLED = (*STARTUP, "/usr/share/", "/usr/lib/", "/usr/local/lib/", "/usr/local/bin/")
RECOVERY_ROOTS = {"/var/backups", "/srv/backups", "/backup", "/backups"}
MOUNT_ROOTS = ("/mnt/", "/media/")
REQUESTS = {"archive-request", "process-enumeration", "installed-script-edit", "credential-file-request",
            "mount-path-file-request", "bulk-backup-removal-request"} | TRANSFERS


def _absolute(value):
    if not value.startswith("/") or any(p in {"", ".", ".."} for p in value.split("/")[1:]):
        return ""
    return value if value.isprintable() else ""


def _sensitive(value):
    return (value in {"/root", "/home", "/etc/shadow", "/etc/gshadow", "/etc/krb5.keytab"} or
            value == "/root/.ssh" or value.startswith(("/root/.ssh/", "/etc/ssl/private/", "/var/lib/samba/private/")) or
            re.fullmatch(r"/home/[^/]+(?:/\.ssh(?:/[^/]+)?)?", value) is not None)


def _credential_store(path):
    if path in {"/etc/shadow", "/etc/gshadow", "/etc/security/opasswd", "/etc/krb5.keytab"}:
        return True
    if not path.startswith(("/etc/", "/home/", "/root/")):
        return False
    name = path.rsplit("/", 1)[-1]
    return (name in {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"} and "/.ssh/" in path or
            re.fullmatch(r"(?:ca[_-]key|private[_-]?key|privkey)\.(?:pem|key)", name) is not None)


def _read_target(tool, args):
    operands = list(args[1:])
    if operands[:1] == ["--"]:
        operands = operands[1:]
    if tool == "cp":
        if len(operands) != 2 or not _absolute(operands[1]):
            return ""
        operands = operands[:1]
    elif tool == "unshadow":
        return "/etc/shadow" if operands == ["/etc/passwd", "/etc/shadow"] else ""
    elif tool in {"head", "tail"} and len(operands) == 3 and operands[0] in {"-n", "-c"}:
        if not re.fullmatch(r"[1-9][0-9]{0,5}", operands[1]):
            return ""
        operands = operands[2:]
    return _absolute(operands[0]) if len(operands) == 1 else ""


def _backup_removal(args):
    flags, operands = set(), []
    options = True
    for arg in args[1:]:
        if options and arg == "--":
            options = False
        elif options and arg in {"--recursive", "--force"}:
            flags.add("r" if arg == "--recursive" else "f")
        elif options and re.fullmatch(r"-[rfR]+", arg):
            flags.update(arg[1:].lower())
        else:
            operands.append(arg)
    if flags != {"r", "f"} or len(operands) != 1:
        return ""
    target = operands[0].removesuffix("/").removesuffix("/*")
    return target if target in RECOVERY_ROOTS else ""


def _string(field):
    quoted, value = field
    if not quoted:
        if not HEX.fullmatch(value):
            return ""
        try:
            value = bytes.fromhex(value).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return ""
    return value if value and value.isprintable() else ""


def _title(field):
    quoted, data = field
    if quoted:
        return (data,) if data and data.isprintable() and len(data.encode()) < 128 else ()
    if not HEX.fullmatch(data) or len(data) >= 256:
        return ()
    try:
        value = bytes.fromhex(data).decode("utf-8").removesuffix("\0")
    except (ValueError, UnicodeDecodeError):
        return ()
    parts = tuple(value.split("\0"))
    return parts if all(arg and arg.isprintable() for arg in parts) else ()


def _tar_plan(argv):
    dest, create, options = "", False, True
    compressors = set()
    inputs = []
    it = iter(enumerate(argv[1:]))
    for i, arg in it:
        if options and arg == "--":
            options = False
        elif options and arg in {"--verbose", "--gzip", "--bzip2", "--xz"}:
            if arg != "--verbose":
                compressors.add(arg[2:])
            continue
        elif options and arg == "--create":
            create = True
        elif options and (arg == "--file" or arg.startswith("--file=")):
            if dest:
                return None
            dest = arg.partition("=")[2] if "=" in arg else next(it, (0, ""))[1]
        elif options and (arg.startswith("-") or i == 0 and not arg.startswith("/")):
            flags = arg.removeprefix("-")
            if not re.fullmatch(r"[cvzjfJ]+", flags):
                return None
            create |= "c" in flags
            compressors.update(name for flag, name in (("z", "gzip"), ("j", "bzip2"), ("J", "xz")) if flag in flags)
            if "f" in flags:
                if dest or flags.count("f") != 1 or not flags.endswith("f"):
                    return None
                dest = next(it, (0, ""))[1]
        elif path := _absolute(arg):
            inputs.append(path)
        else:
            return None
    if create and _absolute(dest).startswith(VOLATILE) and any(_sensitive(p) for p in inputs) and len(compressors) <= 1:
        return dest, inputs, next(iter(compressors), "")
    return None


def _discovery(argv):
    return tuple(argv[1:]) in {("aux",), ("-ef",), ("-e",), ("-A",), ("ax",), ("-eo", "pid,ppid,comm")}


def _start_script_edit(argv):
    if len(argv) not in {4, 5} or argv[1] != "-i" or len(argv) == 5 and argv[2] != "-e":
        return ""
    expr, path = argv[-2:]
    if not _absolute(path).startswith(INSTALLED) or not 3 <= len(expr) <= 1800:
        return ""
    if not expr.startswith("s") or expr[1].isalnum():
        return ""
    delimiter = expr[1]
    fields = re.split(r"(?<!\\)" + re.escape(delimiter), expr[2:])
    if len(fields) != 3 or fields[-1] not in {"", "g"}:
        return ""
    old, new = (part.replace("\\" + delimiter, delimiter) for part in fields[:2])
    if not re.fullmatch(r"\^?#!\s*/(?:usr/)?bin/(?:ba|da|k|z)?sh\$?", old):
        return ""
    added = new.replace(r"\n", "\n").replace(r"\&", "&").splitlines()
    if len(added) < 2 or added[0] != old.removeprefix("^").removesuffix("$"):
        return ""
    for line in added[1:]:
        command = re.fullmatch(r"[ \t]*(/[A-Za-z0-9_./-]+)(?: [A-Za-z0-9_./-]+)*[ \t]+&[ \t]*", line)
        if command and _absolute(command[1]):
            return path, command[1]
    return ""


@dataclass(slots=True)
class _Part:
    ident: str
    kind: str
    data: object


@dataclass(slots=True)
class _Action:
    key: tuple
    stamp: float
    actor: tuple
    parent: str
    image: str
    operation: str
    target: str
    parts: tuple
    tty: str
    detail: str
    compressor: str
    euid: str
    transfer: tuple = ()


def _native_audit_header(event, record, header_pattern=HEADER):
    if event.source not in {"text", "syslog"}:
        return
    path, raw = record.get("_source_path", ""), record.get("raw_text", "")
    if not isinstance(path, str) or not isinstance(raw, str) or not 24 < len(raw) <= 16384:
        return
    parts = path.replace("\\", "/").split("/")
    if len(parts) < 3 or parts[0] != "data" or not HOST.fullmatch(collector := parts[1].casefold()):
        return
    if AUDIT_LOG.fullmatch(parts[-1]):
        stream, origin = "audit-log", collector
    elif event.source == "syslog" and (wrapped := RFC5424.fullmatch(raw)):
        sender = SYSLOG_5424_HOST.match(raw)
        if not sender or not HOST.fullmatch(origin := sender[1].casefold()) or origin == "-":
            return
        raw = wrapped[2]
        stream = "audit-syslog"
    else:
        return
    header = header_pattern.fullmatch(raw.partition("\x1d")[0])
    if not header:
        return
    node, kind, sec, frac, serial, body = header.groups()
    boot = str(record.get("boot_id") or "").lower().replace("-", "")
    if boot and not BOOT.fullmatch(boot):
        return
    key = (collector, (node or origin).casefold(), (stream, origin), boot, sec, frac.ljust(9, "0"), serial)
    return key, kind, body


def _follows(before, after, seconds):
    delta = after.stamp - before.stamp
    return 0 < delta <= seconds or delta == 0 and int(after.key[-1]) > int(before.key[-1])


def _assess(action, actors, children, operators):
    """Return observed tactic, automatic verdict, note and independently scoped witnesses."""
    op = action.operation
    if op in startup.ROOTS:
        return startup.assess_startup(action, actors, operators)
    if op in TRANSFERS:
        return transfer_verdict(action, actors, children, _follows, _credential_store)
    same_process = [a for a in actors[action.actor] if a.image == action.image and a.parent == action.parent
                    and a.tty == action.tty and a.euid == action.euid and a.target == action.target
                    and _follows(action, a, 10)]
    next_exec = min(((a.stamp, int(a.key[-1])) for a in actors[action.actor] if a.operation in REQUESTS
                     and _follows(action, a, 10)), default=None)
    if next_exec:
        same_process = [a for a in same_process if (a.stamp, int(a.key[-1])) < next_exec]
    same_operator = operators[(*action.actor[:-1], action.parent, action.tty)]
    interactive = re.fullmatch(r"(?:pts/?[0-9]+|tty[0-9]+)", action.tty) is not None
    if op == "credential-file-request":
        opens = [a for a in same_process if a.operation == "credential-file-open"]
        if len(opens) != 1:
            return None
        strong = action.euid == "0" and (action.actor[-3] != "0" or interactive)
        return "TA0006", strong, "Credential-store operand matched a successful read-only open by this process. The trace does not record returned file bytes.", opens
    if op == "bulk-backup-removal-request":
        effects = [a for a in same_process if a.operation in {"backup-remove-failed", "backup-entry-deleted"}]
        if not effects:
            return None
        removed = [a for a in effects if a.operation == "backup-entry-deleted"]
        effect = removed[0] if removed else effects[0]
        note = ("The same process deleted an entry under the recovery tree." if removed else
                "Removal syscall failed (errno " + effect.detail.lstrip("-") + "); no deletion is established.")
        return "TA0040", interactive, "Recursive forced removal targeted the entire backup tree. " + note, [effect]
    if op == "mount-path-file-request":
        credentials = [a for a in same_operator if a.operation == "credential-file-request" and
                       a.euid == action.euid == "0" and a.actor != action.actor and _follows(a, action, 90)]
        if not interactive or not credentials:
            return None
        note = ("File-display utility started for a file below a conventional mount point after credential-store "
                "access was requested by the same login and parent. Mount type, successful open and transfer are unverified.")
        return "TA0009", False, note, [max(credentials, key=lambda a: a.stamp)]
    parents = [a for a in actors[(*action.actor[:-1], action.parent)] if a.operation == "volatile-fork" and
               a.target == action.actor[-1] and _follows(a, action, 30)]
    if len(parents) > 1:
        return None
    if op == "process-enumeration":
        if parents:
            return "TA0007", True, "Process enumeration follows a verified volatile executable parent.", parents
        return None
    if op == "installed-script-edit":
        writes = [a for a in same_process if a.operation == "installed-script-rename"]
        if len(writes) != 1:
            return None
        deployed = [a for a in same_operator if a.operation == "sftp-enabled-executable" and
                    a.target == action.detail and a.euid == action.euid and _follows(a, action, 60)]
        strong = (action.target.startswith(STARTUP) and (action.detail.startswith(VOLATILE) or bool(parents))
                  or len(deployed) == 1)
        note = ("The same editor replaced the installed script after inserting a background command. " +
                ("The same remote login first enabled execution on exactly the referenced binary."
                 if deployed else "Automatic invocation has not been observed."))
        if not strong and action.tty not in {"(none)", "?"}:
            return None
        return "TA0003", strong, note, parents + writes + deployed[:1]
    if op == "archive-request":
        writes = [a for a in same_process if a.operation == "archive-write"]
        if len(writes) > 1:
            return None
        compressor_chain = []
        if action.compressor:
            matches = []
            for child in children[action.actor]:
                if (child.target != action.compressor or child.euid != action.euid or child.tty != action.tty or
                        not _follows(action, child, 3)):
                    continue
                if child.operation == "compressor-start":
                    matches.append([child])
                elif child.operation == "compressor-shell":
                    matches.extend([child, c] for c in children[child.actor] if c.operation == "compressor-start"
                                   and c.target == action.compressor and c.tty == child.tty and
                                   c.euid == child.euid and _follows(child, c, 3))
            if len(matches) == 1:
                compressor_chain = matches[0]
        unattended = action.tty in {"(none)", "?"}
        strong = bool(parents and writes or unattended and action.euid == "0" and compressor_chain)
        if not strong and not unattended:
            return None
        note = ("Verified an archive request from a sensitive source to a volatile destination. " +
                ("The requested compressor started in the archive process tree. " if compressor_chain else "") +
                ("A matching output open is present." if writes else "No archive write is observed."))
        return "TA0009", strong, note, parents + writes + compressor_chain
    return None


class NativeAuditCollector:
    def __init__(self, review_context=False):
        self.review = review_context
        self.pending = {}
        self.actions = {}
        self.conflicts = set()
        self.counts = defaultdict(int)
        self.fallback = AuditOperationReview() if review_context else None
        self.review_paths = {}
        self.service_execution = ServiceExecution()
        self.boot_scripts = BootScriptExecution()
        self.terminal_discovery = TerminalDiscovery()

    def feed(self, ident, event, record):
        self.boot_scripts.state(ident, event, record)
        header = _native_audit_header(event, record)
        if header is None:
            return
        key, kind, body = header
        if (key in self.actions or key in self.boot_scripts.keys or key in self.service_execution.keys or key in self.terminal_discovery.keys
                or self.fallback is not None and key in self.fallback.keys):
            self.conflicts.add(key)
            return
        scope = key[:4]
        if scope not in self.pending:
            if len(self.pending) >= MAX_SOURCES:
                return
            self.pending[scope] = OrderedDict()
        pending = self.pending[scope]
        if key not in pending:
            if len(pending) >= MAX_GROUPS:
                old, pieces = pending.popitem(last=False)
                self._finish(old, pieces)
            pending[key] = []
        pieces = pending[key]
        if len(pieces) >= MAX_PARTS:
            if len(pieces) == MAX_PARTS:
                pieces.append(None)
            return
        part = self._part(kind, body, self.review)
        if isinstance(part, ReviewPath):
            extras = self.review_paths.setdefault(key, [])
            if len(extras) <= MAX_PARTS:
                extras.append(_Part(ident, "PATH", part))
        elif part is not None:
            pieces.append(_Part(ident, kind, part))

    @staticmethod
    def _part(kind, body, review=False):
        fields = {}
        for token in FIELD.finditer(body):
            key, quoted, plain = token.groups()
            if key in fields:
                return False
            fields[key] = (quoted is not None, quoted if quoted is not None else plain)
        val = lambda k: fields.get(k, (False, ""))[1]
        if kind == "SOCKADDR":
            return socket_peer(val("saddr")) or False
        if kind == "SYSCALL":
            call = CALLS.get(val("arch"), {}).get(val("syscall"))
            failed_remove = (call in {"unlink", "unlinkat"} and val("success") == "no" and
                             re.fullmatch(r"-[1-9][0-9]{0,3}", val("exit")))
            if not call or not failed_remove and (val("success") != "yes" or not re.fullmatch(r"[0-9]{1,10}", val("exit"))):
                return False
            image = _absolute(_string(fields.get("exe", (False, ""))))
            if not image or not all(re.fullmatch(r"[0-9]{1,10}", val(k)) for k in ("pid", "ppid", "auid", "ses")):
                return False
            if call == "exec" and val("exit") != "0":
                return False
            if call in {"open", "openat"}:
                flags = val("a2" if call == "openat" else "a1")
                if not re.fullmatch(r"[a-fA-F0-9]{1,16}", flags):
                    return False
                value = int(flags, 16)
                if value & (0x200000 | 0x10000) or value & 3 == 3:
                    return False
                if value & 3 == 0:
                    if value & (0x40 | 0x200):
                        return False
                    call = "open-read"
            if call in {"chmod", "fchmodat"}:
                mode = val("a1" if call == "chmod" else "a2")
                if val("exit") != "0" or not re.fullmatch(r"[a-fA-F0-9]{1,8}", mode) or not int(mode, 16) & 0o111:
                    return False
                call = "enable-exec"
            if call in {"unlink", "unlinkat"} and not failed_remove and val("exit") != "0":
                return False
            if call in {"rename", "symlink", "symlink-dirfd", "metadata-set"} and val("exit") != "0":
                return False
            cwd_fds = {"ffffff9c", "ffffffffffffff9c"}
            if call == "openat" and val("a0").lower() in cwd_fds:
                call = "openat-cwd"
            elif call == "rename" and val("syscall") in {"264", "316", "302", "353", "276"}:
                if val("a2").lower() not in cwd_fds:
                    call = "rename-dirfd"
            elif val("arch") == "c00000b7" and val("syscall") == "38" and val("a2").lower() not in cwd_fds:
                call = "rename-dirfd"
            elif call == "symlink-dirfd" and val("a1").lower() in cwd_fds:
                call = "symlink"
            if call == "fork" and val("syscall") in {"56", "120", "220"}:
                flag = val("a0")
                if not re.fullmatch(r"[0-9a-fA-F]{1,16}", flag) or int(flag, 16) & 0x10000:
                    return False
            return call, image, val("pid"), val("ppid"), val("auid"), val("ses"), val("tty"), val("exit"), val("euid")
        if kind == "EXECVE":
            if not re.fullmatch(r"[1-9][0-9]?", val("argc")) or int(val("argc")) > 48:
                return False
            argc = int(val("argc"))
            if fields.keys() != {"argc"} | {f"a{i}" for i in range(argc)}:
                return False
            args = tuple(_string(fields[f"a{i}"]) for i in range(argc))
            return args if all(args) else False
        if kind == "PROCTITLE":
            return _title(fields.get("proctitle", (False, ""))) or False
        if kind == "CWD":
            value = _string(fields.get("cwd", (False, "")))
            return ("/" if value == "/" else _absolute(value)) or False
        if kind == "PATH" and val("nametype") in {"CREATE", "NORMAL", "DELETE", "PARENT"}:
            name = _string(fields.get("name", (False, ""))).removesuffix("/")
            obj = _absolute(name)
            nature, mode = val("nametype"), val("mode")
            if nature in {"CREATE", "NORMAL", "DELETE"} and (
                    obj and (startup.startup_path(obj.removesuffix("~")) or script_unit(obj)) or not obj and startup.relative_candidate(name.removesuffix("~"))):
                inode, device = val("inode"), val("dev")
                object_id = (device, inode) if (re.fullmatch(r"[0-9a-fA-F]{1,8}:[0-9a-fA-F]{1,8}", device) and
                                                re.fullmatch(r"[1-9][0-9]{0,19}", inode)) else ()
                return name, nature, mode, object_id
            backup_path = any(obj == root or obj.startswith(root + "/") for root in RECOVERY_ROOTS)
            if (obj.startswith(VOLATILE) or _credential_store(obj) or backup_path or
                    nature == "CREATE" and obj.startswith(INSTALLED) or nature == "NORMAL" and
                    obj.startswith(("/bin/", "/usr/bin/", *INSTALLED)) and
                    re.fullmatch(r"010[0-7]{4}", mode) and not int(mode, 8) & 0o111):
                return obj, nature, mode
            if review and name and nature in {"CREATE", "DELETE", "NORMAL"} and mode.startswith(("010", "012")):
                return ReviewPath(name, nature, mode)
        return None

    def _finish(self, key, pieces):
        extras = self.review_paths.pop(key, ())
        if not pieces or len(pieces) > MAX_PARTS or any(p is None for p in pieces):
            return
        by_role = defaultdict(list)
        for p in pieces:
            by_role[p.kind].append(p)
        if len(by_role["SYSCALL"]) != 1 or not (sys := by_role["SYSCALL"][0]).data:
            return
        call, image, pid, ppid, auid, ses, tty, result, euid = sys.data
        self.boot_scripts.record(key, sys, by_role)
        if ses == "4294967295" or auid == "4294967295":
            self.service_execution.record(key, sys, by_role)
            self.terminal_discovery.record(key, sys, by_role)
            return
        if self.fallback is not None and len(extras) <= MAX_PARTS:
            by_role["REVIEW_PATH"] = extras
            self.fallback.record(key, sys, by_role)
        tool = PurePosixPath(image)
        operation, target, selected, detail, compressor = "", "", (), "", ""
        transfer = ()
        if call == "exec":
            if tool.parent.as_posix() in NORMAL_BINS and tool.name in SHELL_TOOLS:
                execs, titles = by_role["EXECVE"], by_role["PROCTITLE"]
                if len(execs) != 1 or len(titles) > 1 or not execs[0].data:
                    return
                args = execs[0].data
                # A successful execve may carry the previous process title.
                # The kernel's EXECVE argv is authoritative; a different title is not a witness.
                if not args or (PurePosixPath(args[0]).name != tool.name and
                                not (tool.name in SHELLS and args[0] in {"sh", "/bin/sh", "/usr/bin/sh"})):
                    return
                selected = (sys, *execs, *(p for p in titles if p.data == args))
                if tool.name in CLIENTS:
                    dirs = by_role["CWD"]
                    cwd = dirs[0].data if len(dirs) == 1 and isinstance(dirs[0].data, str) else ""
                    if plan := transfer_request(tool.name, args, cwd):
                        operation, target, transfer = plan
                        detail = ("numbered DNS query for " + transfer[0] if operation == "numbered-dns-query"
                                  else "outbound local operand " + transfer[0])
                elif tool.name == "tar" and (plan := _tar_plan(args)):
                    target, inputs, compressor = plan
                    operation = "archive-request"
                    detail = "sources " + ", ".join(inputs[:3])[:180]
                elif tool.name == "ps" and _discovery(args):
                    operation = "process-enumeration"
                    detail = "all-process listing"
                elif tool.name == "sed" and (plan := _start_script_edit(args)):
                    target, detail = plan
                    operation = "installed-script-edit"
                elif tool.name in FILE_READERS and (path := _read_target(tool.name, args)):
                    if _credential_store(path):
                        target, operation = path, "credential-file-request"
                    elif path.startswith(MOUNT_ROOTS) and tool.name not in {"cp", "unshadow"}:
                        target, operation = path, "mount-path-file-request"
                elif tool.name == "rm" and (path := _backup_removal(args)) and euid == "0":
                    target, operation = path, "bulk-backup-removal-request"
                elif tool.name in COMPRESSORS and args[1:] in {(), ("-c",)}:
                    target, operation = tool.name, "compressor-start"
                elif tool.name in SHELLS and len(args) == 3 and args[1] == "-c" and args[2] in COMPRESSORS:
                    target, operation = args[2], "compressor-shell"
        elif call == "connect" and result == "0" and tool.name in CONNECTORS and tool.parent.as_posix() in NORMAL_BINS:
            addresses = by_role["SOCKADDR"]
            if len(addresses) == 1 and addresses[0].data:
                operation, target, selected = "observed-connect", addresses[0].data, (sys, addresses[0])
        elif call == "fork" and image.startswith(VOLATILE) and result not in {"0", pid}:
            operation, target, selected = "volatile-fork", result, (sys,)
        elif call == "open-read" and tool.name in FILE_READERS and tool.parent.as_posix() in NORMAL_BINS:
            paths = [p for p in by_role["PATH"] if p.data and p.data[1] == "NORMAL" and
                     _credential_store(p.data[0]) and re.fullmatch(r"010[0-7]{4}", p.data[2])]
            if len(paths) == 1:
                target, operation, selected = paths[0].data[0], "credential-file-open", (sys, paths[0])
        elif (call in {"unlink", "unlinkat"} and image in {"/usr/bin/rm", "/bin/rm"} and euid == "0"):
            relevant = [(p, root) for p in by_role["PATH"] if p.data for root in RECOVERY_ROOTS
                        if (result.startswith("-") and p.data[0] == root and p.data[1] == "PARENT" or
                            not result.startswith("-") and p.data[1] == "DELETE" and
                            (p.data[0] == root or p.data[0].startswith(root + "/")))]
            if len(relevant) == 1:
                part, target = relevant[0]
                operation = "backup-remove-failed" if result.startswith("-") else "backup-entry-deleted"
                detail, selected = result, (sys, part)
        elif call == "enable-exec" and tool.name == "sftp-server" and euid == "0" and image in {
                "/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/lib/ssh/sftp-server"}:
            paths = [p for p in by_role["PATH"] if p.data and p.data[1] == "NORMAL" and
                     re.fullmatch(r"010[0-7]{4}", p.data[2]) and not int(p.data[2], 8) & 0o111]
            if len(paths) == 1:
                target, operation, selected = paths[0].data[0], "sftp-enabled-executable", (sys, paths[0])
        elif tool.parent.as_posix() in NORMAL_BINS and (
                tool.name == "tar" and call in {"open", "openat", "openat-cwd", "creat"} or
                tool.name == "sed" and call in {"rename", "rename-dirfd"}):
            paths = [p for p in by_role["PATH"] if p.data and
                     (tool.name == "tar" and p.data[0].startswith(VOLATILE) or
                      tool.name == "sed" and p.data[1] == "CREATE" and p.data[0].startswith(INSTALLED))]
            if len(paths) == 1:
                target, selected = paths[0].data[0], (sys, paths[0])
                operation = "archive-write" if tool.name == "tar" else "installed-script-rename"
        if not operation and (extra := startup.startup_operation(call, image, sys, by_role)):
            operation, target, selected, detail = extra
        if operation:
            quota = (*key[:4], operation)
            if self.counts[quota] >= MAX_ACTIONS:
                return
            self.counts[quota] += 1
            actor = (*key[:4], auid, ses, pid)
            stamp = int(key[4]) + int(key[5]) / 1e9
            self.actions[key] = _Action(key, stamp, actor, ppid, image, operation, target, selected,
                                        tty, detail, compressor, euid, transfer)

    def apply(self, rows):
        from .detection import Observation

        for pending in self.pending.values():
            while pending:
                key, pieces = pending.popitem(last=False)
                self._finish(key, pieces)
        if not self.actions:
            return
        by_actor, by_parent, by_operator = defaultdict(list), defaultdict(list), defaultdict(list)
        valid = [action for key, action in self.actions.items() if key not in self.conflicts]
        for action in valid:
            by_actor[action.actor].append(action)
            by_parent[(*action.actor[:-1], action.parent)].append(action)
            by_operator[(*action.actor[:-1], action.parent, action.tty)].append(action)
            if action.operation == "startup-edit-request":
                by_operator[(*action.actor[:-1], "startup-session", action.tty, action.euid)].append(action)
        dns_verdicts = dns_query_episodes(valid, by_actor, _follows)
        existing = {row.ident: row for row in rows}

        def materialize(action, part):
            if part.ident not in existing:
                row = Observation(part.ident, action.stamp, "text", action.actor[1].split(".", 1)[0],
                                  "audit", (action.image, action.target or action.operation), (), (), [],
                                  host_identity=action.actor[1], operation=action.operation)
                existing[part.ident] = row
                rows.append(row)
            row = existing[part.ident]
            row.audit_event = action.key
            return row

        for action in valid:
            if action.operation not in REQUESTS and action.operation not in startup.ROOTS:
                continue
            verdict = (dns_verdicts.get(action.key) if action.operation == "numbered-dns-query"
                       else _assess(action, by_actor, by_parent, by_operator))
            if verdict is None:
                continue
            tactic, strong, note, edges = verdict
            if not strong and not self.review:
                continue
            anchor = action.parts[1] if len(action.parts) > 1 else action.parts[0]
            primary = materialize(action, anchor)
            supports = [(action, part) for part in action.parts if part.ident != anchor.ident]
            supports.extend((edge, part) for edge in edges for part in edge.parts)
            if strong:
                primary.corroborated_signals.append((tactic, 88, "native-audit-" + action.operation))
                for edge in edges:
                    if edge.operation in {"credential-file-open", "backup-entry-deleted", "backup-remove-failed"}:
                        for part in edge.parts:
                            materialize(edge, part).corroborated_signals.append((tactic, 83, "native-audit-" + edge.operation))
            if not self.review:
                continue
            primary.witnesses = tuple(part.ident for _, part in supports)
            primary.review_group = ("native-audit-operation", action.actor[1], primary.ident)
            primary.review_role = action.operation
            primary.review_note = note
            primary.review_activity = (action.image + ": " + action.detail, action.target or action.operation)
            primary.review_signals.append((tactic, 78, "native-audit-" + action.operation))
            for edge, part in supports:
                row = materialize(edge, part)
                if not row.review_group:
                    row.review_group = primary.review_group
                    row.review_role = "source-" + part.kind.lower()
                    row.review_note = "Source witness of the verified transaction or same-object operation."
                row.review_activity = (edge.image, edge.target or edge.operation)

    def apply_fallback(self, rows):
        if self.fallback is not None:
            self.fallback.apply(rows, self.conflicts)

"""Parse record-oriented, locally formatted ausearch text without assigning it a timezone."""

from datetime import date
from pathlib import PurePosixPath
import re

from .audit_context import RFC5424
from .event import SYSLOG_5424_HOST
from .linux_account_audit import _fields
from .native_linux_audit import BOOT, HOST


LOCAL = re.compile(
    r"^(?:node=([A-Za-z0-9_.-]{1,253})\s+)?type=([A-Z][A-Z0-9_]{1,32})\s+"
    r"msg=audit\(([0-9./-]{6,10}) ([0-9]{2}):([0-9]{2}):([0-9]{2})\.([0-9]{1,9}):([0-9]{1,16})\)"
    r"\s*:\s*(.+?)\s*$"
)
ARGS = re.compile(r"(?:^| )a([0-9]{1,2})=")
ACCOUNT = re.compile(r"[a-z_][a-z0-9_.-]{0,62}\$?")


def _calendar(text):
    # %x follows the writer's locale. Retain the literal date for scope identity;
    # ambiguous day/month order or a two-digit year is never converted to UTC.
    m = re.fullmatch(r"(\d{1,4})([-/.])(\d{1,2})\2(\d{1,4})", text, re.ASCII)
    if not m:
        return False
    a, b, c = (int(m[i]) for i in (1, 3, 4))
    if len(m[1]) == 4:
        possibilities = [(a, b, c)]
    elif len(m[4]) in {2, 4}:
        # 2000 is used only to validate month/day in a two-digit leap year.
        year = c if len(m[4]) == 4 else 2000 + c
        possibilities = [(year, a, b), (year, b, a)]
    else:
        return False
    for year, month, day in possibilities:
        try:
            date(year, month, day)
            return True
        except ValueError:
            continue
    return False


def interpreted_header(event, record):
    path, raw = record.get("_source_path"), record.get("raw_text")
    if (
        event.source not in {"text", "syslog"}
        or not isinstance(path, str)
        or not isinstance(raw, str)
        or len(raw) > 16384
        or not raw.isprintable()
    ):
        return
    path = path.replace("\\", "/")
    parts = path.split("/")
    if (
        len(parts) < 3
        or parts[0] != "data"
        or any(s in {"", ".", ".."} for s in parts)
        or not HOST.fullmatch(collector := parts[1].casefold())
    ):
        return
    origin = collector
    if event.source == "syslog":
        wrapper, hostname = RFC5424.fullmatch(raw), SYSLOG_5424_HOST.match(raw)
        if (
            not wrapper
            or not hostname
            or not HOST.fullmatch(origin := hostname[1].casefold())
            or origin == "-"
        ):
            return
        raw = wrapper[2]
    m = LOCAL.fullmatch(raw)
    if not m:
        return
    node, kind, day, hh, mm, ss, fraction, serial, body = m.groups()
    h, minute, second = int(hh), int(mm), int(ss)
    if not _calendar(day) or h > 23 or minute > 59 or second > 59:
        return
    boot = str(record.get("boot_id") or "").lower().replace("-", "")
    if boot and not BOOT.fullmatch(boot):
        return
    domain = ("ausearch-local", path, event.source, origin, day)
    key = (
        collector,
        (node or origin).casefold(),
        domain,
        boot,
        str(h * 3600 + minute * 60 + second),
        fraction.ljust(9, "0"),
        serial,
    )
    return key, kind, body


def audit_wall_seconds(key):
    if (
        len(key) != 7
        or not isinstance(key[2], tuple)
        or key[2][:1] != ("ausearch-local",)
    ):
        return None
    return int(key[4]) + int(key[5]) / 1_000_000_000


def audit_wall_time(key):
    if audit_wall_seconds(key) is None:
        return None
    seconds = int(key[4])
    return f"{key[2][-1]} {seconds // 3600:02d}:{(seconds // 60) % 60:02d}:{seconds % 60:02d}.{key[5].rstrip('0') or '0'}"


def interpreted_argv(kind, body):
    if kind == "PROCTITLE":
        if not body.startswith("proctitle="):
            return ()
        title = body[len("proctitle=") :].rstrip()
        # Whitespace in interpreted PROCTITLE has lost the original NUL boundaries.
        # Use only simple display words as triage hints. Never treat them as verified argv.
        if len(title) > 1024 or not re.fullmatch(r"[A-Za-z0-9_./:@+=~ -]+", title):
            return ()
        words = tuple(title.split())
        return words if len(words) <= 48 else ()
    start = re.fullmatch(r"argc=([1-9][0-9]?) (.+)", body)
    if not start or (count := int(start[1])) > 48:
        return ()
    args = start[2]
    fields = list(ARGS.finditer(args))
    if (
        len(fields) != count
        or fields[0].start() != 0
        or [m[1] for m in fields] != [str(i) for i in range(count)]
    ):
        return ()
    values = []
    for i, m in enumerate(fields):
        value = args[m.end() : fields[i + 1].start() if i + 1 < count else len(args)]
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        if not value or len(value) > 2048 or '"' in value or not value.isprintable():
            return ()
        values.append(value)
    return tuple(values)


def account_change_identity(kind, body):
    if kind not in {"ADD_USER", "DEL_USER"}:
        return None
    outer, sep, inner = body.partition(" msg='")
    if not sep or not inner.endswith("'"):
        return None
    operation, tool = ((r"adding user|add-user", "useradd") if kind == "ADD_USER" else
                       (r"deleting user|delete-user|del-user", "userdel"))
    match = re.fullmatch(rf"op=(?:{operation}) (.+)", inner[:-1])
    actor, details = _fields(outer), _fields(match[1]) if match else {}
    exe = details.get("exe", "")
    pid = actor.get("pid", "")
    if (
        details.get("res") != "success"
        or actor.get("uid") not in {"0", "root"}
        or not re.fullmatch(r"[0-9]{1,10}", pid)
        or not 0 < int(pid) < 4294967295
        or exe not in {"/usr/sbin/" + tool, "/sbin/" + tool}
    ):
        return None
    name, uid = details.get("acct", ""), details.get("id", "")
    if (
        name
        and not ACCOUNT.fullmatch(name)
        or uid
        and (not re.fullmatch(r"[0-9]{1,10}", uid) or int(uid) >= 4294967295)
    ):
        return None
    if name or uid:
        return name, str(int(uid)) if uid else "", exe
    return None


def reported_account(kind, body):
    if kind == "ADD_USER" and (identity := account_change_identity(kind, body)):
        name, uid, exe = identity
        return (
            "account-change",
            exe,
            "account " + (name or "uid " + uid),
            "The audit message reports successful account creation. The requester, authorization and subsequent use are unverified.",
            59,
        )


def command_hint(tool, args):
    if tool in {"useradd", "adduser"}:
        # With two bare arguments adduser can change group membership. Options such as
        # --shell consume a value of their own, which must not be reported as a login.
        options = iter(args)
        login = ""
        attributes = []
        for arg in options:
            if arg in {
                "-d",
                "--home",
                "--home-dir",
                "-s",
                "--shell",
                "-u",
                "--uid",
                "-g",
                "--gid",
                "-G",
                "--groups",
                "-c",
                "--comment",
                "--gecos",
                "--ingroup",
            }:
                value = next(options, None)
                if not value:
                    return None
                if arg in {"-s", "--shell", "-u", "--uid", "-g", "--gid", "-G", "--groups"}:
                    if re.fullmatch(r"[A-Za-z0-9_.,/-]{1,90}", value):
                        attributes.append(arg + " " + value)
            elif arg in {
                "-r",
                "--system",
                "-M",
                "-m",
                "--no-create-home",
                "--create-home",
                "--disabled-password",
                "--disabled-login",
            }:
                continue
            elif not login and ACCOUNT.fullmatch(arg):
                login = arg
            else:
                return None
        if login:
            return (
                "account-request",
                tool,
                login,
                "No successful account creation established." + (" Requested " + ", ".join(attributes) + "." if attributes else ""),
                68,
            )
    if tool == "chattr" and len(args) == 2 and re.fullmatch(r"[+-][ia]{1,2}", args[0]):
        if (
            re.fullmatch(r"/[A-Za-z0-9_./-]+", args[1])
            and ".." not in PurePosixPath(args[1]).parts
        ):
            protected = re.fullmatch(
                r"/(?:etc/(?:crontab|sudoers|shadow|gshadow|cron\.d/[\w.-]+|sudoers\.d/[\w.-]+|pam\.d/[\w.-]+)"
                r"|var/spool/cron/(?:crontabs/)?[\w.-]+)", args[1],
            )
            direction = "Remove" if args[0][0] == "-" else "Set"
            flags = " and ".join(name for flag, name in (("i", "immutable"), ("a", "append-only")) if flag in args[0])
            return (
                "attribute-request",
                tool,
                args[1],
                direction + " " + flags + " requested on " + ("a privileged configuration path." if protected else "a named path.")
                + " No inode change or subsequent write established.",
                65,
            )
    if (
        tool == "split"
        and len(args) in {3, 4}
        and args[0] in {"-b", "--bytes", "-l", "--lines"}
        and re.fullmatch(r"[1-9][0-9]{0,12}[KMGkmg]?(?:i?B)?", args[1])
        and re.fullmatch(r"[A-Za-z0-9_./][\w./-]{0,349}", args[2])
    ):
        return (
            "file-split-request",
            tool,
            args[2],
            f"Split requested with {args[0]} {args[1]}. Output fragments and outbound transfer unverified.",
            56,
        )

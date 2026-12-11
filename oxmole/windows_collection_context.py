"""Reconstruct restricted SCP pulls staged into a document-named Windows tar output."""

import ntpath
import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass
from .event import original_windows_command

GUID = re.compile(r"\{[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\}")
SYSBIN = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\(?:openssh\\(scp|ssh)\.exe|(tar)\.exe)")
TEMP = re.compile(r"[a-z]:\\(?:users\\[^\\]+\\appdata\\local\\temp|windows\\temp)\\.+")
REMOTE = re.compile(
    r"([A-Za-z_][\w.-]{0,63})@([a-zA-Z0-9][a-zA-Z0-9.-]{0,252}):"
    r"(/(?:root|home/[^/]+|srv|var/lib)/[A-Za-z0-9_./ -]+)"
)
TOKEN = re.compile(r'\s*(?:"([^"\r\n]+)"|([^\s"]+))(?=\s|$)')
DOCS = {
    ".pdf",
    ".txt",
    ".csv",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".sql",
    ".db",
    ".sqlite",
    ".json",
    ".odt",
    ".ods",
}
DISGUISE = {".pdf", ".jpg", ".jpeg", ".png", ".rtf"}
TRACKED_FILES = DOCS | DISGUISE
HELPER_OPTIONS = {
    "-oforwardagent=no",
    "-opermitlocalcommand=no",
    "-oclearallforwardings=yes",
    "-oremotecommand=none",
    "-orequesttty=no",
}
HOST = re.compile(r"[a-z0-9][a-z0-9_.-]{0,252}")
MAX_FACTS = 8192
MAX_PROCESSES = 16384


def _guid(s):
    return s if GUID.fullmatch(s) and any(c not in "0-{}" for c in s) else ""


def _tokens(s):
    if not s or len(s) > 4096 or any(c in s for c in "\r\n^&|<>%!*?`"):
        return ()
    s = s.strip()
    result = []
    pos = 0
    while pos < len(s):
        token = TOKEN.match(s, pos)
        if not token or len(result) >= 48:
            return ()
        result.append(token[1] or token[2])
        pos = token.end()
    return tuple(result)


def _local(value, cwd=""):
    value = value.replace("/", "\\").lower()
    if (
        not value
        or any(c in value for c in '"<>|*?%!')
        or "\\\\" in value
        or any(x == ".." or x.rstrip(" .") != x and x not in {".", ""} for x in value.split("\\"))
    ):
        return ""
    if not re.match(r"^[a-z]:\\", value):
        if value.startswith("\\") or ":" in value or not cwd:
            return ""
        value = ntpath.join(cwd, value)
    if not re.fullmatch(r"[a-z]:\\[^:\r\n]+", value):
        return ""
    return ntpath.normpath(value)


def _plan(tool, command, cwd, image):
    argv = _tokens(command)
    if not argv or argv[0].lower() not in {tool, tool + ".exe", image}:
        return ()
    args = argv[1:]
    if tool == "scp":
        if len(args) < 2 or any(not re.fullmatch(r"-[rpqBC]+", v) for v in args[:-2]):
            return ()
        remote = REMOTE.fullmatch(args[-2])
        dest = _local(args[-1], cwd)
        if (
            not remote
            or not TEMP.fullmatch(dest)
            or "//" in remote[3]
            or any(p in {".", ".."} for p in remote[3].split("/"))
            or posixpath.splitext(remote[3])[1].casefold() not in DOCS
        ):
            return ()
        return remote[1], remote[2].casefold(), remote[3], dest
    if tool == "ssh":
        if args.count("-l") != 1 or args.count("--") != 1:
            return ()
        at = args.index("--")
        if at < 2 or len(args) != at + 3 or args[at - 2] != "-l":
            return ()
        options = args[: at - 2]
        # -F, proxy commands, jump hosts and other arbitrary overrides may
        # direct this process elsewhere. Accept the local OpenSSH helper flags.
        if any(
            a not in {"-x", "-q", "-T"} and (not a.startswith("-o") or a.casefold() not in HELPER_OPTIONS)
            for a in options
        ):
            return ()
        remote_call = _tokens(args[-1])
        if (
            len(remote_call) < 3
            or remote_call[0] not in {"scp", "/usr/bin/scp", "/bin/scp"}
            or any(not re.fullmatch("-[rfpq]+", v) for v in remote_call[1:-1])
            or not any("f" in v for v in remote_call[1:-1])
        ):
            return ()
        return args[at - 1], args[at + 1].casefold(), remote_call[-1]
    # bsdtar archives one source operand. No transforms, exclude lists,
    # directory-changing flags, response files, remote targets or stdin.
    flags = set()
    while args and args[0].startswith("-"):
        flag, *rest = args
        args = tuple(rest)
        if flag in {"--create", "--auto-compress", "--gzip", "--file"}:
            flag = {"--create": "-c", "--auto-compress": "-a", "--gzip": "-z", "--file": "-f"}[flag]
        if not re.fullmatch(r"-[cazjf]+", flag) or flags.intersection(flag[1:]):
            return ()
        flags.update(flag[1:])
        if "f" in flag:
            if not flag.endswith("f"):
                return ()
            break
    if not {"c", "f"} <= flags or len(args) != 2 or any(a.startswith("-") for a in args):
        return ()
    output, source = (_local(a, cwd) for a in args)
    if not TEMP.fullmatch(source) or not TEMP.fullmatch(output) or ntpath.splitext(output)[1] not in DISGUISE:
        return ()
    return source, output


@dataclass(frozen=True, slots=True)
class Fact:
    ident: str
    role: str
    time: float
    guid: str
    pid: str
    image: str
    user: str
    path: str = ""
    parent: tuple = ()
    login: tuple = ()
    plan: tuple = ()


class WindowsCollectionCollector:
    def __init__(self):
        self.scopes = {}

    def feed(self, ident, event, record):
        if (
            event.source != "windows"
            or event.event_id not in {"1", "5", "11", "23", "26"}
            or event.timestamp is None
        ):
            return
        f = event.fields
        if (
            f.get("provider") != "microsoft-windows-sysmon"
            or f.get("channel") != "microsoft-windows-sysmon/operational"
            or not _guid(event.process_guid)
            or not event.pid
        ):
            return
        machine = f.get("computer", "")
        parts = event.path.split("/")
        if (
            len(parts) < 3
            or parts[0] != "data"
            or not HOST.fullmatch(parts[1])
            or not HOST.fullmatch(machine)
        ):
            return
        key = parts[1], machine
        if key not in self.scopes:
            if len(self.scopes) >= 64:
                return
            self.scopes[key] = ({}, [], [])
        bucket = self.scopes[key]
        if bucket is None:
            return
        starts, events, ends = bucket
        args = (event.timestamp, event.process_guid, event.pid, event.image, event.user)
        if event.event_id == "1":
            if len(starts) >= MAX_PROCESSES:
                self.scopes[key] = None
                return
            guid = event.process_guid
            starts[guid] = starts.get(guid, 0) + 1
            if not (image := SYSBIN.fullmatch(event.image)):
                return
            tool = image[1] or image[2]
            cwd = _local(f.get("currentdirectory", ""))
            logon = _guid(f.get("logonguid", ""))
            if not logon or not event.user or not cwd:
                return
            if plan := _plan(tool, original_windows_command(record), cwd, event.image):
                events.append(
                    Fact(
                        ident,
                        tool,
                        *args,
                        parent=(event.parent_guid, event.ppid, event.parent),
                        login=(event.user, logon),
                        plan=plan,
                    )
                )
        elif event.event_id == "5":
            if SYSBIN.fullmatch(event.image):
                ends.append(Fact(ident, "exit", *args))
        elif (
            (target := _local(event.target))
            and TEMP.fullmatch(target)
            and ntpath.splitext(target)[1] in TRACKED_FILES
        ):
            events.append(Fact(ident, "file" if event.event_id == "11" else "delete", *args, path=target))
        if len(events) + len(ends) > MAX_FACTS:
            self.scopes[key] = None

    @staticmethod
    def _episodes(bucket):
        starts, events, ends = bucket
        transfers, archives, helpers, files, terminations = (
            defaultdict(list),
            [],
            defaultdict(list),
            defaultdict(list),
            defaultdict(list),
        )
        for e in ends:
            terminations[e.guid].append(e)
        for e in events:
            if e.role == "scp":
                transfers[e.login].append(e)
            elif e.role == "tar":
                archives.append(e)
            elif e.role == "ssh":
                helpers[e.parent[0]].append(e)
            else:
                files[e.path].append(e)

        def writes(process, path, window=120):
            rows = [e for e in files.get(path, ()) if process.time <= e.time <= process.time + window]
            if len(rows) != 1:
                return ()
            row = rows[0]
            if (
                row.role != "file"
                or row.guid != process.guid
                or row.pid != process.pid
                or row.image != process.image
                or row.user
                and row.user != process.user
                or any(e.time <= row.time for e in terminations[process.guid])
            ):
                return ()
            return (row,)

        for archive in archives:
            target, output = archive.plan
            if starts.get(archive.guid) != 1 or not (created := writes(archive, output)):
                continue
            matches = []
            for copy in transfers[archive.login]:
                if starts.get(copy.guid) != 1 or not 0 < archive.time - copy.time <= 1200:
                    continue
                remote_user, host, source, local = copy.plan
                base = posixpath.basename(source).lower()
                for dest in {ntpath.join(local, base), local}:
                    if dest == local and ntpath.basename(local) != base:
                        continue
                    if (
                        target not in {dest, ntpath.dirname(dest)}
                        or output == dest
                        or not (staged := writes(copy, dest))
                    ):
                        continue
                    write = staged[0]
                    if not write.time < archive.time or any(
                        e is not write and write.time <= e.time <= created[0].time for e in files[dest]
                    ):
                        continue
                    peers = [
                        p
                        for p in helpers[copy.guid]
                        if p.parent == (copy.guid, copy.pid, copy.image)
                        and p.login == copy.login
                        and p.plan == (remote_user, host, source)
                        and starts.get(p.guid) == 1
                        and copy.time <= p.time <= write.time
                        and not any(e.time <= p.time for e in terminations[p.guid])
                    ]
                    if len(peers) == 1:
                        matches.append((copy, peers[0], write, archive, created[0]))
            if len(matches) == 1 and len({p.ident for p in matches[0]}) == 5:
                yield matches[0]

    def apply(self, rows, review_context=False):
        from .detection import Observation

        index = None
        for (_, machine), bucket in self.scopes.items():
            if not bucket:
                continue
            for facts in self._episodes(bucket):
                if index is None:
                    index = {r.ident: r for r in rows}
                copy, helper, staged, archive, output = facts
                notes = (
                    (
                        copy,
                        87,
                        "restricted-remote-file-staging",
                        "SCP requested the remote file into the temporary staging location.",
                    ),
                    (
                        helper,
                        83,
                        "corroborated-scp-fetch-helper",
                        "The SCP child SSH process named the same remote user, host and source path.",
                    ),
                    (
                        staged,
                        93,
                        "materialized-remote-file-staging",
                        "The SCP process created the matching file under the temporary staging location.",
                    ),
                    (
                        archive,
                        91,
                        "document-named-archive-request",
                        "The archiver selected this staged file or its containing directory and a document-named output.",
                    ),
                    (
                        output,
                        95,
                        "document-named-staging-archive",
                        "Sysmon recorded this archiver creating that output. Archive contents and onward transfer are unknown.",
                    ),
                )
                for p, strength, reason, note in notes:
                    if p.ident not in index:
                        row = Observation(
                            p.ident,
                            p.time,
                            "windows",
                            machine.split(".", 1)[0],
                            "process" if p.plan else "file",
                            (p.image, p.path or p.role),
                            (),
                            (),
                            [],
                            host_identity=machine,
                            operation=p.role,
                        )
                        index[p.ident] = row
                        rows.append(row)
                    row = index[p.ident]
                    if row.host_identity in {"", machine.split(".", 1)[0]}:
                        row.host_identity = machine
                    row.review_only = False
                    signal = ("TA0009", strength, reason)
                    if signal not in row.corroborated_signals:
                        row.corroborated_signals.append(signal)
                    if review_context and not row.review_group:
                        row.review_group = ("windows-staged-collection", machine, archive.ident)
                        row.review_role = p.role
                        row.review_note = note
                        row.review_activity = (p.image, p.path or p.role)
                        row.witnesses = tuple(q.ident for q in facts if q.ident != p.ident)

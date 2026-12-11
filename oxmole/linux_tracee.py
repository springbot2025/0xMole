"""Review scoped Tracee boot-clock events and corroborate native transfer staging and socket attempts."""

from ast import Dict, literal_eval, parse
from bisect import bisect_left
from collections import Counter, defaultdict, OrderedDict
from dataclasses import dataclass
from itertools import groupby, islice
from ipaddress import ip_address
from math import inf, isfinite, nextafter
from pathlib import PurePosixPath
import re
import json
import sqlite3


REQUIRED = {
    "timestamp",
    "processId",
    "threadId",
    "parentProcessId",
    "userId",
    "mountNamespace",
    "processName",
    "hostName",
    "eventId",
    "eventName",
    "returnValue",
}
TYPES = {
    "execve": 59,
    "openat": 257,
    "security_file_open": 1005,
    "connect": 42,
    "clone": 56,
    "exit": 60,
    "exit_group": 231,
}
REGISTER = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
PROC_FILES = {"/proc/cpuinfo", "/proc/meminfo", "/proc/version", "/etc/os-release", "/etc/issue"}
ARCHIVE = re.compile(r"[^/\x00-\x1f]{1,180}\.(?:tar(?:\.(?:gz|bz2|xz|zst))?|tgz|tbz2?|txz)$", re.I)
TRAFFIC = "volatile-process-staged-by-archive-and-observed-probing"
PARENTED_CLONE_FLAGS = {
    "0",
    "SIGCHLD",
    "CLONE_VM",
    "CLONE_VFORK",
    "CLONE_FS",
    "CLONE_FILES",
    "CLONE_SIGHAND",
    "CLONE_SYSVSEM",
    "CLONE_SETTLS",
    "CLONE_PIDFD",
    "CLONE_PARENT_SETTID",
    "CLONE_CHILD_CLEARTID",
    "CLONE_CHILD_SETTID",
}


def _number(x):
    if type(x) is int:
        return x
    if isinstance(x, str) and re.fullmatch(r"-?(?:0|[1-9][0-9]{0,18})", x):
        return int(x)
    return None


def _path(v):
    if (
        not isinstance(v, str)
        or not v.startswith("/")
        or len(v) > 1024
        or not v.isprintable()
        or "\\" in v
    ):
        return ""
    p = PurePosixPath(v)
    return v if str(p) == v and ".." not in p.parts and not v.startswith("//") else ""


def _volatile(v):
    p = PurePosixPath(v)
    return (
        _path(v)
        and v.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
        and any(x.startswith(".") and x not in {"..", "."} for x in p.parts[1:-1])
    )


def _operands(r):
    args = r.get("args")
    if not isinstance(args, list) or len(args) > 32 or _number(r.get("argsNum")) != len(args):
        return None
    out = {}
    for field in args:
        if not isinstance(field, dict) or not {"name", "type", "value"} <= field.keys():
            return None
        k, t = field["name"], field["type"]
        if (
            not isinstance(k, str)
            or not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", k)
            or k in out
            or not isinstance(t, str)
        ):
            return None
        out[k] = (t, field["value"])
    return out


def _get(a, k, types):
    t, v = a.get(k, ("", None))
    return v if t in types else None


def _address(value):
    if isinstance(value, str):
        if len(value) > 256:
            return
        try:
            tree = parse(value, mode="eval").body
            if not isinstance(tree, Dict) or len(tree.keys) > 8:
                return
            value = literal_eval(tree)
            if len(value) != len(tree.keys):
                return
        except (ValueError, SyntaxError, TypeError, RecursionError):
            return
    if not isinstance(value, dict):
        return
    family = value.get("sa_family")
    if not isinstance(family, str) or family not in {"AF_INET", "AF_INET6"}:
        return
    key = "sin" if family == "AF_INET" else "sin6"
    addr = value.get(key + "_addr")
    try:
        ip = ip_address(addr) if isinstance(addr, str) else None
    except ValueError:
        return
    port = _number(value.get(key + "_port"))
    if (
        ip is None
        or ip.version != (4 if family == "AF_INET" else 6)
        or ip.is_unspecified
        or ip.is_loopback
        or ip.is_multicast
        or not port
        or not 1 <= port <= 65535
    ):
        return
    return str(ip), port


@dataclass(slots=True)
class Fact:
    id: str
    scope: tuple
    t: float
    pid: int
    tid: int
    ppid: int
    user: int
    name: str
    kind: str
    result: int
    path: str = ""
    argv: tuple = ()
    obj: tuple = ()


class Contacts:
    """Sort accepted native contacts by process, port and boot clock; spill only large scenes."""
    MEMORY_ROWS = 32768

    def __init__(self):
        self.pending = []
        self.store = None

    def add(self, f):
        addr, port, fd = f.obj
        self.pending.append((json.dumps(f.scope), f.pid, f.ppid, f.user, f.name, port,
                             f.t, addr, fd, f.tid, f.result, f.id))
        if len(self.pending) >= self.MEMORY_ROWS:
            if self.store is None:
                self.store = sqlite3.connect("")
                self.store.execute("CREATE TABLE records(scope,pid,ppid,user,name,port,t,addr,fd,tid,result,id)")
            self.flush()

    def flush(self):
        self.store.executemany("INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", self.pending)
        self.pending.clear()

    def groups(self):
        if self.store is None:
            rows = sorted(self.pending)
        else:
            self.flush()
            rows = self.store.execute("SELECT * FROM records ORDER BY scope,pid,ppid,user,name,port,t,addr,fd,tid,result,id")
        try:
            for key, records in groupby(rows, key=lambda row: row[:6]):
                text, pid, ppid, user, name, port = key
                scope = tuple(json.loads(text))
                yield (scope, pid), (Fact(row[11], scope, row[6], pid, row[9], ppid, user, name, "connect",
                                          row[10], obj=(row[7], port, row[8])) for row in records)
        finally:
            self.pending.clear()
            if self.store is not None:
                self.store.close()


def _four_connections(adjacency):
    """Return four distinct addresses using four distinct descriptors, if the window permits."""
    assigned = {}
    def augment(addr, seen):
        # An augmenting path of size at most four can occupy only three other
        # descriptors. Four distinct choices per address suffice.
        for fd, fact in islice(adjacency[addr].items(), 4):
            if fd in seen:
                continue
            seen.add(fd)
            old = assigned.get(fd)
            if old is None or augment(old.obj[0], seen):
                assigned[fd] = fact
                return True
        return False
    for addr in adjacency:
        if augment(addr, set()) and len(assigned) == 4:
            return sorted(assigned.values(), key=lambda fact: (fact.t, fact.obj, fact.id))
    return []


class TraceeCollector:
    def __init__(self):
        self.execs = defaultdict(list)
        self.bounds = defaultdict(list)
        self.births = defaultdict(list)
        self.uncertain_births = defaultdict(list)
        self.exits = defaultdict(list)
        self.clocks = {}
        self.io = defaultdict(list)
        self.contacts = Contacts()
        self.overflow = set()

    def _keep(self, table, key, record, maximum):
        if key in self.overflow:
            return
        if key not in table and len(table) >= 8192:
            return
        items = table[key]
        if len(items) >= maximum:
            self.overflow.add(key)
            items.clear()
            return
        items.append(record)

    def feed(self, ident, r):
        if "mountNamespace" not in r or not REQUIRED <= r.keys():
            return False
        ev = r["eventName"]
        host = r["hostName"]
        name = r["processName"]
        file = r.get("_source_path", "")
        vals = [
            _number(r[k])
            for k in (
                "processId",
                "threadId",
                "parentProcessId",
                "userId",
                "mountNamespace",
                "returnValue",
            )
        ]
        if (
            not isinstance(host, str)
            or not REGISTER.fullmatch(host)
            or not isinstance(file, str)
            or not file.startswith("data/")
            or not isinstance(name, str)
            or not name
            or not name.isprintable()
            or len(name) > 64
            or None in vals
        ):
            return True
        pid, tid, ppid, user, mount, retval = vals
        t = r["timestamp"]
        if (
            type(t) not in {int, float}
            or not 0 <= t <= 366 * 86400 * 20
            or not isfinite(t)
            or not 0 < pid <= 2**31 - 1
            or not 0 < tid <= 2**31 - 1
            or not 0 <= ppid <= 2**31 - 1
            or not 0 <= user < 2**32
            or not 0 < mount < 2**64
        ):
            return True
        boot = r.get("bootId", r.get("boot_id", ""))
        pidns = r.get("pidNamespace", "")
        container = r.get("containerId", "")
        if "bootId" in r and "boot_id" in r and r["bootId"] != r["boot_id"]:
            return True
        if not all(
            type(x) in {int, str} and (x == "" or REGISTER.fullmatch(str(x)))
            for x in (boot, pidns, container)
        ):
            return True
        scope = (file, host.casefold(), mount, str(pidns), str(container), str(boot))
        if not boot:
            # A new low clock value within one unversioned input can denote a
            # reboot. A conservative partition also handles concatenated captures.
            peak, epoch = self.clocks.get(scope, (t, 0))
            if peak - t > 2:
                epoch += 1
                peak = t
            if len(self.clocks) >= 8192 and scope not in self.clocks:
                return True
            self.clocks[scope] = max(t, peak), epoch
            scope = (*scope, epoch)
        if not isinstance(ev, str) or ev not in TYPES or _number(r["eventId"]) != TYPES[ev]:
            return True
        key = (scope, pid)
        clock = float(t)
        # The BETH projection carries boot-relative seconds, never UTC.
        f = Fact(ident, scope, clock, pid, tid, ppid, user, name, ev, retval)
        if ev == "execve" and retval == 0:
            self._keep(self.bounds, key, clock, 256)
        if ev in {"exit", "exit_group"}:
            if ev == "exit_group" or pid == tid:
                self._keep(self.bounds, key, clock, 256)
                self._keep(self.exits, key, clock, 256)
            return True
        a = _operands(r)
        if ev == "clone":
            if 0 < retval <= 2**31 - 1:
                flags = _get(a or {}, "flags", {"unsigned int", "int"})
                self._keep(self.bounds, (scope, retval), clock, 256)
                if isinstance(flags, str) and set(flags.split("|")) <= PARENTED_CLONE_FLAGS:
                    self._keep(self.births, (scope, retval), f, 256)
                else:
                    self._keep(self.uncertain_births, (scope, retval), clock, 256)
            return True
        if a is None:
            return True
        if ev == "connect":
            if retval not in {0, -115}:
                return True
            fd = _number(_get(a, "sockfd", {"int"}))
            length = _number(_get(a, "addrlen", {"int", "socklen_t"}))
            if fd is None or fd < 0 or length not in {16, 28}:
                return True
            peer = _address(_get(a, "addr", {"struct sockaddr*", "const struct sockaddr*"}))
            if not peer or (":" in peer[0]) != (length == 28):
                return True
            f.obj = (peer[0], peer[1], fd)
            self.contacts.add(f)
            return True
        if ev == "execve":
            if retval != 0:
                return True
            # Any successful exec is a process generation boundary, even when
            # its name or operands cannot support security attribution.
            path = _path(_get(a, "pathname", {"const char*", "char*"}))
            argv = _get(a, "argv", {"const char*const*", "char**", "const char**"})
            if (
                not path
                or not isinstance(argv, list)
                or not 1 <= len(argv) <= 96
                or not all(isinstance(x, str) and len(x) <= 1024 for x in argv)
            ):
                return True
            if argv[0] not in {path, PurePosixPath(path).name}:
                return True
            f.path = path
            f.argv = tuple(argv)
            self._keep(self.execs, key, f, 256)
            return True
        path = _get(a, "pathname", {"const char*", "char*"})
        flags = _get(a, "flags", {"int", "unsigned int"})
        if not isinstance(path, str) or not isinstance(flags, str):
            return True
        access = set(flags.split("|"))
        absolute = _path(path)
        clean_rel = bool(
            path
            and not path.startswith("/")
            and len(path) <= 512
            and str(PurePosixPath(path)) == path
            and ".." not in PurePosixPath(path).parts
        )
        relevant = (
            path in PROC_FILES
            or bool(ARCHIVE.fullmatch(PurePosixPath(path).name))
            or bool(absolute and _volatile(path))
        )
        if not relevant and not (ev == "openat" and clean_rel and "O_CREAT" in access):
            return True
        f.path = path
        if ev == "security_file_open":
            inode = _number(_get(a, "inode", {"unsigned long", "ino_t"}))
            dev = _number(_get(a, "dev", {"dev_t", "unsigned long"}))
            if not absolute or retval != 0 or inode is None or inode <= 0 or dev is None or dev < 0:
                return True
            f.obj = (dev, inode, frozenset(access))
        else:
            if retval < 0 or not (absolute or clean_rel and _number(_get(a, "dirfd", {"int"})) == -100):
                return True
            f.obj = (frozenset(access),)
        self._keep(self.io, key, f, 2048)
        return True

    def _generation(self, key, when):
        if key in self.overflow:
            return
        boundaries = self.bounds.get(key, ())
        pos = bisect_left(boundaries, when)
        if pos == 0 or (pos < len(boundaries) and boundaries[pos] == when):
            return
        latest = boundaries[pos - 1]
        if pos >= 2 and boundaries[pos - 2] == latest:
            return
        candidates = [e for e in self.execs.get(key, ()) if e.t == latest]
        if len(candidates) == 1:
            return candidates[0]

    def _contact_episodes(self):
        for key, records in self.contacts.groups():
            generation = None
            matched = False
            window = OrderedDict()
            adjacency = defaultdict(dict)
            descriptors = Counter()
            for f in records:
                image = self._generation(key, f.t)
                if image is not generation:
                    generation = image
                    window.clear()
                    adjacency.clear()
                    descriptors.clear()
                    matched = False
                if matched or not image or not _volatile(image.path):
                    continue
                while window and f.t > nextafter(next(iter(window.values())).t + .20, inf):
                    _, old = window.popitem(last=False)
                    addr, _, fd = old.obj
                    descriptors[fd] -= 1
                    if descriptors[fd] == 0:
                        del descriptors[fd]
                    del adjacency[addr][fd]
                    if not adjacency[addr]:
                        del adjacency[addr]
                addr, _, fd = f.obj
                link = (addr, fd)
                if link not in window:
                    descriptors[fd] += 1
                window[link] = f
                window.move_to_end(link)
                adjacency[addr][fd] = f
                if len(adjacency) >= 4 and len(descriptors) >= 4:
                    hits = _four_connections(adjacency)
                    if hits:
                        matched = True
                        yield image, hits

    def _reads(self, launch, archive):
        key = (launch.scope, launch.pid)
        records = self.io.get(key, ())
        hooks = [
            f
            for f in records
            if f.kind == "security_file_open"
            and f.ppid == launch.ppid
            and f.user == launch.user
            and f.name == PurePosixPath(launch.path).name
            and f.path.rsplit("/", 1)[-1] == archive
            and _volatile(f.path)
            and "O_RDONLY" in f.obj[-1]
            and 0 <= f.t - launch.t <= 5
        ]
        result = []
        for f in hooks:
            opened = [
                o
                for o in records
                if o.kind == "openat"
                and o.tid == f.tid
                and o.user == launch.user
                and o.ppid == launch.ppid
                and o.name == f.name
                and o.path in {archive, f.path}
                and "O_RDONLY" in o.obj[-1]
                and 0 <= o.t - f.t <= 0.01
                and self._generation(key, o.t) is launch
            ]
            if len(opened) == 1:
                result.append((f, opened[0]))
        return result

    def _archive_create(self, launch, archive_open, started):
        """Bind the kernel's absolute path to the same extractor's successful exclusive creation."""
        key = launch.scope, launch.pid
        needs = {"O_CREAT", "O_EXCL"}
        records = [
            r
            for r in self.io.get(key, ())
            if archive_open.t < r.t < started.t
            and r.ppid == launch.ppid
            and r.user == launch.user
            and r.name == PurePosixPath(launch.path).name
            and needs <= r.obj[-1]
            and r.obj[-1] & {"O_WRONLY", "O_RDWR"}
            and self._generation(key, r.t) is launch
        ]
        hooks = [r for r in records if r.kind == "security_file_open" and r.path == started.path]
        if len(hooks) != 1:
            return ()
        hook = hooks[0]
        nearby = [
            r
            for r in records
            if r.kind == "openat"
            and r.tid == hook.tid
            and 0 <= r.t - hook.t <= 0.01
            and (r.path == hook.path or not r.path.startswith("/") and hook.path.endswith("/" + r.path))
        ]
        if len(nearby) != 1:
            return ()
        opened = nearby[0]
        if any(
            r.kind == "security_file_open" and r.tid == hook.tid and hook.t < r.t <= opened.t
            for r in records
        ):
            return ()
        return hook, opened

    def _ssh_branch(self, e):
        pid, ppid, clock, child_image = e.pid, e.ppid, e.t, e.name
        shell_births = set()
        for _ in range(10):
            key = e.scope, pid
            births = [b for b in self.births.get(key, ()) if 0 <= clock - b.t <= 180]
            if key in self.overflow or not births:
                return
            births.sort(key=lambda b: b.t)
            b = births[-1]
            if (
                len(births) > 1
                and births[-2].t == b.t
                or b.pid == pid
                or any(b.t <= x <= clock for x in self.exits.get(key, ()))
                or any(b.t <= x <= clock for x in self.uncertain_births.get(key, ()))
            ):
                return
            if b.pid != ppid:
                # A live child can be reparented to init after its original
                # launcher exits. Require its own independent post-fork exec
                # that still names the recorded birth parent.
                if ppid != 1 or not any(
                    x.ppid == b.pid and x.user == e.user and b.t <= x.t <= min(clock, b.t + 5)
                    for x in self.execs.get(key, ())
                ):
                    return
            if child_image in {"bash", "sh", "dash", "ksh", "zsh"}:
                shell_births.add(b.id)
            if child_image == "sshd" and b.name == "sshd" and b.user == 0 and e.user != 0:
                return b.id, shell_births
            if b.user != e.user:
                return
            pid, ppid, clock, child_image = b.pid, b.ppid, b.t, b.name

    def apply(self, rows):
        from .detection import Observation

        for times in self.bounds.values():
            times.sort()
        index = {r.ident: r for r in rows}

        def mark(f, tactic, role, note, group, score):
            if f.id not in index:
                obs = Observation(
                    f.id,
                    None,
                    "tracee",
                    f.scope[1],
                    "audit",
                    ("kernel " + f.kind, role),
                    (),
                    (),
                    [],
                    host_identity=f.scope[1],
                    operation=f.kind,
                )
                index[f.id] = obs
                rows.append(obs)
            obs = index[f.id]
            obs.review_group = ("tracee-process-evidence", group)
            obs.review_role = role
            obs.review_note = (
                f"Boot clock {f.t:.6f}s, UID {f.user}, PID {f.pid}, parent {f.ppid}. {note}"
            )
            if score:
                obs.corroborated_signals.append((tactic, score, TRAFFIC))
            else:
                obs.review_signals.append(("", 64, "observed-native-tracee-context"))

        archives = defaultdict(list)
        for key, execs in self.execs.items():
            for e in execs:
                if e.path not in {"/bin/tar", "/usr/bin/tar"} or not 3 <= len(e.argv) <= 4:
                    continue
                if len(e.argv) == 3:
                    opts = e.argv[1].removeprefix("-")
                elif e.argv[2] == "-f" and e.argv[1].startswith("-"):
                    opts = e.argv[1][1:] + "f"
                else:
                    continue
                if not re.fullmatch(r"[xvjJz]{1,5}f", opts) or opts.count("x") != 1:
                    continue
                filename = e.argv[-1]
                if not ARCHIVE.fullmatch(filename):
                    continue
                pairs = self._reads(e, filename)
                if len(pairs) == 1:
                    archives[e.scope, e.ppid, e.user].append((e, *pairs[0]))
        used = set()
        for image, hits in self._contact_episodes():
            first = hits[0]
            key = (first.scope, first.pid)
            if (
                not image
                or image.id in used
                or not _volatile(image.path)
                or first.name != PurePosixPath(image.path).name
            ):
                continue
            if any(
                self._generation(key, h.t) is not image or h.ppid != image.ppid or h.user != image.user
                for h in hits
            ):
                continue
            parent = self._generation((image.scope, image.ppid), image.t)
            if (
                not parent
                or parent.pid == image.pid
                or parent.user != image.user
                or not _volatile(parent.path)
                or not 0 < image.t - parent.t <= 15
            ):
                continue
            if (
                not image.path.startswith(str(PurePosixPath(parent.path).parent) + "/")
                or image.path == parent.path
            ):
                continue
            matching = [
                (a, hook, fd)
                for a, hook, fd in archives.get((parent.scope, parent.ppid, parent.user), ())
                if len({a.pid, parent.pid, image.pid, parent.ppid}) == 4
                and 0 < parent.t - fd.t <= 60
                and (parent.scope, parent.ppid) not in self.overflow
                and not any(
                    a.t <= q <= parent.t for q in self.bounds.get((parent.scope, parent.ppid), ())
                )
                and parent.path.startswith(str(PurePosixPath(hook.path).parent) + "/")
            ]
            if len(matching) != 1:
                continue
            a, h, fd = matching[0]
            used.add(image.id)
            g = image.id
            mark(
                a,
                "TA0005",
                "unpack request",
                "The archive program requested extraction, and its own successful open was observed.",
                g,
                84,
            )
            mark(
                h,
                "",
                "archive read hook",
                "The kernel file-open hook names the same archive as the adjacent successful read-only open.",
                g,
                81,
            )
            mark(
                fd,
                "TA0005",
                "archive opened",
                "The extractor obtained a read-only descriptor for the named archive.",
                g,
                83,
            )
            for e in (parent, image):
                created = self._archive_create(a, fd, e)
                note = "Successful execve in the archive's hidden temporary directory. Parent and child process generations match."
                if created:
                    note += " The extractor also successfully created this precise pathname."
                    for r, role in zip(created, ("extraction target hook", "extraction target opened")):
                        mark(
                            r,
                            "",
                            role,
                            "The same extractor requested exclusive creation of the later executed pathname and obtained a writable descriptor. File contents are unobserved.",
                            g,
                            0,
                        )
                mark(e, "TA0002", "temporary executable launch", note, g, 89)
            # The archive reader's fork can observe the same object before the
            # decompressor exec. Mark only the hook, keeping its result explicit.
            for (scope, pid), records in self.io.items():
                if scope != a.scope or pid == a.pid:
                    continue
                peers = [
                    p
                    for p in records
                    if p.kind == "security_file_open"
                    and p.ppid == a.pid
                    and p.name == PurePosixPath(a.path).name
                    and p.user == a.user
                    and p.path == h.path
                    and p.obj == h.obj
                    and 0 <= p.t - fd.t <= 0.15
                ]
                for p in peers[:1]:
                    if self._generation((scope, a.pid), p.t) is a:
                        mark(
                            p,
                            "",
                            "archive child file hook",
                            "The extractor's recorded child reached the same file-open hook for the same device and inode. File-descriptor success is unobserved on this child.",
                            g,
                            77,
                        )
            branch = self._ssh_branch(parent)
            for (scope, _), execs in self.execs.items():
                if scope != a.scope:
                    continue
                for e in execs:
                    if e.user != a.user or abs(parent.t - e.t) > 60:
                        continue
                    lineage = self._ssh_branch(e)
                    if branch and lineage and branch[0] != lineage[0]:
                        continue
                    same_branch = bool(branch and lineage and branch[0] == lineage[0])
                    same_shell = bool(same_branch and branch[1] & lineage[1])
                    if (
                        e.path in {"/usr/bin/cat", "/bin/cat"}
                        and len(e.argv) == 2
                        and e.argv[1] in PROC_FILES
                    ):
                        rec = self.io.get((scope, e.pid), ())
                        actual = [
                            v
                            for v in rec
                            if v.path == e.argv[1]
                            and v.kind == "openat"
                            and v.user == e.user
                            and v.ppid == e.ppid
                            and v.name == "cat"
                            and "O_RDONLY" in v.obj[-1]
                            and 0 < v.t - e.t <= 2
                            and self._generation((scope, e.pid), v.t) is e
                        ]
                        if len(actual) != 1:
                            continue
                        o = actual[0]
                        hook = [
                            v
                            for v in rec
                            if v.kind == "security_file_open"
                            and v.path == o.path
                            and v.tid == o.tid
                            and v.user == e.user
                            and v.ppid == e.ppid
                            and v.name == "cat"
                            and "O_RDONLY" in v.obj[-1]
                            and 0 <= o.t - v.t <= 0.01
                        ]
                        if len(hook) != 1:
                            continue
                        for v, role in [
                            (e, "system information requested"),
                            (o, "system information opened"),
                            (hook[0], "system information hook"),
                        ]:
                            mark(
                                v,
                                "TA0007" if same_branch else "",
                                role,
                                "The program requested and opened an OS information file. "
                                + (
                                    "The same forked SSH child led to the later staging."
                                    if same_branch
                                    else "Session lineage is unavailable."
                                ),
                                e.id,
                                82 if same_branch else 0,
                            )
                    elif (
                        e.path in {"/bin/sleep", "/usr/bin/sleep"}
                        and len(e.argv) == 2
                        and re.fullmatch(r"(?:[1-9][0-9]{0,4}(?:\.[0-9]{1,3})?)[smh]?", e.argv[1])
                        and (same_shell or e.ppid == a.ppid and a.t <= e.t <= parent.t)
                    ):
                        mark(
                            e,
                            "",
                            "timed delay requested",
                            "A process in the observed staging branch started a timed delay. Only the requested delay is recorded.",
                            g,
                            77 if same_shell else 0,
                        )
            for f in hits:
                outcome = (
                    "connect returned EINPROGRESS; completion was not recorded."
                    if f.result == -115
                    else "connect returned zero."
                )
                mark(
                    f,
                    "",
                    "socket attempt",
                    outcome
                    + " Distinct destinations were requested on the same port by this executable.",
                    g,
                    82,
                )

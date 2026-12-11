"""Review native package-request provenance in bounded, source-scoped CamFlow PROV-JSON graphs."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from pathlib import PurePosixPath
from urllib.parse import urlsplit
import re

PROV = "http://www.w3.org/ns/prov"
CAM = "http://www.camflow.org"
TOOLS = {"wget", "curl", "dpkg", "rpm", "apt", "apt-get", "dnf", "yum"}
PACK = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+%~=-]{0,170}\.(?:deb|rpm)", re.I)
QNAME = re.compile(r"[A-Za-z0-9_+./=:-]{1,174}")
PATH = re.compile(r"[A-Za-z0-9._+~=/:-]{1,420}")
CMD_NAMESPACES = ("mntns", "pidns", "netns")
LIMIT = 250000
MAX_TICKS = 120000


def number(v):
    if type(v) is int:
        return v if 0 <= v < 2**64 else None
    if isinstance(v, str) and re.fullmatch(r"[0-9]{1,20}", v):
        n = int(v)
        if n < 2**64:
            return n
    return None


def package_path(name):
    if not isinstance(name, str) or not PATH.fullmatch(name) or name.startswith("//"):
        return ""
    p = PurePosixPath(name)
    if ".." in p.parts or not PACK.fullmatch(p.name):
        return ""
    text = name.removeprefix("./")
    return text if str(p) == text else ""


def authority(u):
    if not isinstance(u, str) or len(u) > 600 or any(x.isspace() or ord(x) < 32 for x in u):
        return
    try:
        has_scheme = "://" in u
        parsed = urlsplit(u if has_scheme else "//" + u)
        if has_scheme and parsed.scheme not in {"http", "https"}:
            return
        h = parsed.hostname
        if (
            not h
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            return
        port = parsed.port
        numeric = False
        try:
            h = str(ip_address(h))
            numeric = True
        except ValueError:
            if not re.fullmatch(r"(?i)[a-z0-9](?:[.a-z0-9-]{0,248}[a-z0-9])?", h) or "." not in h:
                return
        path = package_path(parsed.path)
        if not path or not path.startswith("/"):
            return
        return h, PurePosixPath(path).name, numeric and parsed.scheme != "https"
    except ValueError:
        return


def tool(v):
    name = v.rsplit("/", 1)[-1]
    return (
        name
        if v == name
        or v in ("/usr/bin/" + name, "/usr/local/bin/" + name, "/bin/" + name, "/usr/sbin/" + name)
        else ""
    )


@dataclass(frozen=True, slots=True)
class Request:
    role: str
    program: str
    package: str
    origin: str = ""
    risky: bool = False
    wrapper: bool = False


def request(words):
    if not 2 <= len(words) <= 12:
        return
    wrapper = tool(words[0]) == "sudo"
    if wrapper:
        words = words[1:]
    if not words:
        return
    program = tool(words[0])
    opts = list(words[1:])
    if program in {"wget", "curl"}:
        urls = [(arg, remote) for arg in opts if (remote := authority(arg))]
        if len(urls) != 1:
            return
        url, (host, name, risky) = urls[0]
        if opts[-1] != url:
            return
        opts = opts[:-1]
        output = ""
        insecure = "-k" in opts or "--insecure" in opts or "--no-check-certificate" in opts
        if program == "wget":
            opts = [x for x in opts if x not in {"-q", "--quiet", "--no-check-certificate", "--"}]
            if not opts:
                output = name
            elif len(opts) == 2 and opts[0] in {"-O", "--output-document"}:
                output = package_path(opts[1])
        else:
            opts = [
                x
                for x in opts
                if x
                not in {"-f", "--fail", "-L", "--location", "-s", "--silent", "-k", "--insecure", "--"}
            ]
            if opts in (["-O"], ["--remote-name"]):
                output = name
            elif len(opts) == 2 and opts[0] in {"-o", "--output"}:
                output = package_path(opts[1])
        if output:
            return Request("fetch", program, output, host, risky or insecure, wrapper)
    if len(opts) != 2 or not (path := package_path(opts[1])):
        return
    flag = opts[0]
    if program == "dpkg" and flag in {"-i", "--install"} and path.lower().endswith(".deb"):
        pass
    elif program == "rpm" and re.fullmatch(r"-[iU][vh]{0,2}", flag) and path.lower().endswith(".rpm"):
        pass
    elif program in {"apt", "apt-get", "dnf", "yum"} and flag == "install" and "/" in opts[1]:
        pass
    else:
        return
    return Request("install", program, path, wrapper=wrapper)


@dataclass(frozen=True, slots=True)
class Batch:
    record: str
    ids: tuple
    tick: int
    wall: datetime
    action: Request
    declarations: tuple = ()


class Graph:
    def __init__(self):
        self.batches = []
        self.args = {}
        self.arg_edges = defaultdict(list)
        self.exec_edges = defaultdict(list)
        self.names = defaultdict(list)
        self.nodes = {}
        self.versions = {}
        self.conflicts = set()
        self.edge_ids = {}
        self.owners = defaultdict(set)
        self.io = defaultdict(list)
        self.closed = False

    def node(self, ref, typ, identity, version, details):
        value = (typ, identity, version, details)
        old = self.nodes.setdefault(ref, value)
        if old != value:
            self.conflicts.add(ref)

    def backing(self, batch):
        """Resolve argv -> one exact memory version <- executable, with its real named executable."""
        edges = [self.arg_edges.get(i, ()) for i in batch.ids]
        if any(i in self.conflicts for i in batch.ids):
            return None
        if not any(edges):
            return ("partial", (), (), "")
        if any(len(v) != 1 or v[0][0] in self.conflicts or not v[0][3] for v in edges):
            return None
        roots = {v[0][1] for v in edges}
        if len(roots) != 1:
            return None
        mem = next(iter(roots))
        m = self.nodes.get(mem)
        if not m or m[0] != "process_memory" or mem in self.conflicts:
            return None
        if any(v[0][2] != batch.tick for v in edges):
            return None
        if self.owners[mem] != set(batch.ids):
            return None
        ex = self.exec_edges.get(mem, ())
        if len(ex) != 1:
            return ("linked", tuple((v[0][4], "arg") for v in edges), m[3], mem) if not ex else None
        eid, f, tick, allowed, physical = ex[0]
        if not allowed or eid in self.conflicts or tick != batch.tick:
            return None
        node = self.nodes.get(f)
        if not node or node[0] != "file" or f in self.conflicts:
            return None
        found = set()
        seen = set()
        # A name on an earlier version applies only through explicit same-inode version edges.
        for _ in range(12):
            if f in seen or f in self.conflicts:
                return None
            seen.add(f)
            for edge, p, _, ok, _ in self.names.get(f, ()):
                n = self.nodes.get(p)
                if edge in self.conflicts or p in self.conflicts or not ok:
                    return None
                if n and n[0] == "path":
                    found.add(n[3])
            if found or f not in self.versions:
                break
            edge, prev, _, ok, _ = self.versions[f]
            old = self.nodes.get(prev)
            if (
                edge in self.conflicts
                or not ok
                or not old
                or old[:2] != node[:2]
                or old[2] + 1 != node[2]
            ):
                return None
            f, node = prev, old
        if len(found) > 1:
            return None
        if found and tool(next(iter(found))) != (
            "sudo" if batch.action.wrapper else batch.action.program
        ):
            return None
        ids = tuple(dict.fromkeys([*((v[0][4], "arg") for v in edges), (physical, "exec")]))
        return ("exec" if found else "linked", ids, m[3], mem)

    def events(self):
        batches = {b.ids: b for b in self.batches}
        for group in self.owners.values():
            if not 2 <= len(group) <= 12 or not group <= self.args.keys():
                continue
            facts = sorted((self.args[ref], ref) for ref in group)
            ids = tuple(x[1] for x in facts)
            if ids in batches:
                continue
            ns = [r[0][0] for r in facts]
            if ns != list(range(ns[0], ns[0] + len(ns))) or len({r[0][1] for r in facts}) != 1:
                continue
            words = [r[0][2] for r in facts]
            act = request(words)
            if not act:
                continue
            _, tick, _, physical, date = facts[-1][0]
            try:
                wall = datetime.strptime(date, "%Y:%m:%dT%H:%M:%S")
            except ValueError:
                continue
            batches[ids] = Batch(
                physical, ids, tick, wall, act, tuple(dict.fromkeys(x[0][3] for x in facts))
            )
        return [(b, proof) for b in batches.values() if (proof := self.backing(b))]

    def descends(self, new, old):
        # A producer's numeric ID is reusable. Accept only directed version edges and matching node identity.
        for _ in range(12):
            if new in self.conflicts or old in self.conflicts or new not in self.nodes:
                return False
            if new == old:
                return True
            edge = self.versions.get(new)
            if not edge or not edge[3] or edge[0] in self.conflicts:
                return False
            node = self.nodes[new]
            previous = self.nodes.get(edge[1])
            if not previous or previous[:2] != node[:2] or previous[2] + 1 != node[2]:
                return False
            new = edge[1]
        return False


class CamFlowCollector:
    def __init__(self, review_context=True):
        self.review = review_context
        self.graphs = {}

    def feed(self, ident, r):
        prefixes = r.get("prefix")
        if not isinstance(prefixes, dict) or len(prefixes) > 16:
            return False
        ns = {
            p: u.rstrip("/#")
            for p, u in prefixes.items()
            if isinstance(p, str) and isinstance(u, str) and len(u) <= 180
        }
        cf = [p for p, u in ns.items() if u in {CAM, "https://www.camflow.org"}]
        prov = [p for p, u in ns.items() if u == PROV]
        if (
            len(cf) != 1
            or len(prov) != 1
            or not (
                {"entity", "activity", "wasDerivedFrom", "used", "wasGeneratedBy", "wasInformedBy"}
                & r.keys()
            )
        ):
            return False
        if not self.review:
            return True
        file = r.get("_source_path", "")
        if not isinstance(file, str) or not file.startswith("data/") or len(file) > 512:
            return True
        c = cf[0] + ":"
        p = prov[0] + ":"

        def ref(value):
            if not isinstance(value, str) or ":" not in value:
                return ""
            prefix, local = value.split(":", 1)
            if ns.get(prefix) not in {CAM, "https://www.camflow.org"} or not QNAME.fullmatch(local):
                return ""
            return local

        batches = defaultdict(list)
        for group in ("entity", "wasDerivedFrom"):
            data = r.get(group, {})
            if not isinstance(data, dict) or len(data) > 8192:
                continue
            for q, v in data.items():
                if not isinstance(v, dict):
                    continue
                kind = v.get(p + "type")
                if kind not in (
                    "argv",
                    "process_memory",
                    "file",
                    "path",
                    "arg",
                    "exec",
                    "named",
                    "version_entity",
                ):
                    continue
                uid = ref(q)
                machine = ref(v.get(c + "machine_id"))
                boot = number(v.get(c + "boot_id"))
                epoch = number(v.get(c + "epoch"))
                tick = number(v.get(c + "jiffies"))
                ni = number(v.get(c + "id"))
                if not uid or not machine or None in (boot, epoch, tick, ni):
                    continue
                scope = (file, machine, boot, epoch)
                if scope not in self.graphs:
                    if len(self.graphs) >= 8:
                        continue
                    self.graphs[scope] = Graph()
                g = self.graphs[scope]
                if g.closed:
                    continue
                if len(g.nodes) + len(g.edge_ids) >= LIMIT:
                    g.closed = True
                    continue
                if group == "entity":
                    ver = number(v.get(c + "version"))
                    if ver is None:
                        continue
                    if kind == "argv":
                        word = v.get(c + "value")
                        trunc = v.get(c + "truncated")
                        if (
                            not isinstance(word, str)
                            or not 0 < len(word) <= 620
                            or not word.isprintable()
                            or trunc not in (False, "false")
                        ):
                            g.conflicts.add(uid)
                            continue
                        g.node(uid, kind, ni, ver, word)
                        date = v.get(c + "date")
                        if not isinstance(date, str) or len(date) != 19:
                            continue
                        argv_fact = (ni, tick, word, ident, date)
                        if g.args.setdefault(uid, argv_fact) != argv_fact:
                            g.conflicts.add(uid)
                        batches[scope, tick, date].append((ni, uid, word))
                    elif kind == "path":
                        path = v.get(c + "pathname")
                        if isinstance(path, str) and PATH.fullmatch(path):
                            g.node(uid, kind, ni, ver, path)
                    elif kind == "process_memory":
                        nsvals = tuple(number(v.get(c + x)) for x in CMD_NAMESPACES)
                        g.node(uid, kind, ni, ver, nsvals)
                    elif kind == "file":
                        g.node(uid, kind, ni, ver, None)
                elif kind in {"arg", "exec", "named", "version_entity"}:
                    a = ref(v.get(p + "usedEntity"))
                    b = ref(v.get(p + "generatedEntity"))
                    if not a or not b or a == b:
                        continue
                    ok = v.get(c + "allowed") in (True, "true")
                    fingerprint = (kind, a, b, tick, ok)
                    if uid in g.edge_ids:
                        if g.edge_ids[uid] != fingerprint:
                            g.conflicts.add(uid)
                        continue
                    g.edge_ids[uid] = fingerprint
                    dest = (uid, b if kind == "arg" else a, tick, ok, ident)
                    if kind == "arg":
                        g.arg_edges[a].append(dest)
                        g.owners[b].add(a)
                    elif kind == "exec":
                        g.exec_edges[b].append(dest)
                    elif kind == "named":
                        g.names[b].append(dest)
                    else:
                        if b in g.versions and g.versions[b] != dest:
                            g.conflicts.add(b)
                        g.versions[b] = dest
        # A native block may also relate an allowed read/write to the precise task's memory version.
        # Keep only a named package file: other process/file traffic cannot corroborate these requests.
        if (
            isinstance(r.get("entity"), dict)
            and isinstance(r.get("used"), dict)
            and isinstance(r.get("wasDerivedFrom"), dict)
        ):
            local_names = set()
            for q, v in r.get("entity", {}).items():
                if (
                    isinstance(v, dict)
                    and v.get(p + "type") == "path"
                    and package_path(v.get(c + "pathname"))
                ):
                    local_names.add(ref(q))
            if local_names:
                self._file_io(ident, r, c, p, ref, file, local_names)
        for (scope, tick, date), args in batches.items():
            if len(args) > 12 or not isinstance(date, str):
                continue
            try:
                wall = datetime.strptime(date, "%Y:%m:%dT%H:%M:%S")
            except ValueError:
                continue
            args.sort()
            seq = [n for n, _, _ in args]
            if seq != list(range(seq[0], seq[0] + len(seq))):
                continue
            a = request([w for _, _, w in args])
            g = self.graphs[scope]
            if a and not g.closed and len(g.batches) < 1024:
                g.batches.append(Batch(ident, tuple(u for _, u, _ in args), tick, wall, a))
        return True

    def _file_io(self, ident, r, c, p, ref, file, paths):
        tasks = defaultdict(set)
        objects = defaultdict(set)
        ops = []
        local_tasks = {}
        for section in ("activity", "wasDerivedFrom", "used", "wasGeneratedBy"):
            data = r.get(section, {})
            if not isinstance(data, dict) or len(data) > 8192:
                return
            for q, v in data.items():
                if not isinstance(v, dict):
                    continue
                typ = v.get(p + "type")
                if not isinstance(typ, str):
                    continue
                machine = ref(v.get(c + "machine_id"))
                boot = number(v.get(c + "boot_id"))
                epoch = number(v.get(c + "epoch"))
                tick = number(v.get(c + "jiffies"))
                scope = (file, machine, boot, epoch)
                if (
                    section == "activity"
                    and typ == "task"
                    and number(v.get(c + "version")) is not None
                    and number(v.get(c + "id")) is not None
                ):
                    pid = number(v.get(c + "pid"))
                    if pid and ref(q):
                        local_tasks[scope, ref(q)] = (pid, number(v.get(c + "version")))
                    continue
                if (
                    v.get(c + "allowed") not in (True, "true")
                    or tick is None
                    or scope not in self.graphs
                ):
                    continue
                if (
                    section == "wasDerivedFrom"
                    and typ == "named"
                    and ref(v.get(p + "usedEntity")) in paths
                ):
                    objects[scope, ref(v.get(p + "generatedEntity"))].add(
                        (ref(v[p + "usedEntity"]), ref(q))
                    )
                if section == "used" and typ == "memory_read":
                    tasks[scope, ref(v.get(p + "activity")), tick].add(
                        (ref(v.get(p + "entity")), ref(q))
                    )
                if (section, typ) in {("used", "read"), ("wasGeneratedBy", "write")}:
                    ops.append(
                        (scope, tick, ref(v.get(p + "activity")), ref(v.get(p + "entity")), typ, ref(q))
                    )
                if section in ("used", "wasGeneratedBy") and typ in ("memory_read", "read", "write"):
                    graph = self.graphs[scope]
                    eid = ref(q)
                    sig = (section, typ, ref(v.get(p + "activity")), ref(v.get(p + "entity")), tick)
                    if eid and graph.edge_ids.setdefault(eid, sig) != sig:
                        graph.conflicts.add(eid)
        for scope, tick, task, fid, op, eid in ops:
            names = objects.get((scope, fid), ())
            mems = tasks.get((scope, task, tick), ())
            g = self.graphs[scope]
            if (
                (scope, task) not in local_tasks
                or not task
                or not fid
                or len(mems) != 1
                or len(names) != 1
                or len(g.io) >= 8192
            ):
                continue
            path_id, name_edge = next(iter(names))
            memory, mem_edge = next(iter(mems))
            path = g.nodes.get(path_id)
            node = g.nodes.get(fid)
            if path and node and path[0] == "path" and node[0] == "file":
                group = g.io[PurePosixPath(path[3]).name]
                if len(group) < 32:
                    group.append(
                        (op, fid, memory, tick, ident, (eid, name_edge, mem_edge, path_id, task))
                    )

    def apply(self, rows):
        from .detection import Observation

        emitted = set()
        for (source, machine, boot, epoch), g in self.graphs.items():
            if g.closed:
                continue
            requests = g.events()
            fetches = defaultdict(list)
            for b, proof in requests:
                if b.action.role == "fetch":
                    fetches[b.action.package].append((b, proof))
            for ins, ip in requests:
                if ins.action.role != "install":
                    continue
                candidates = [
                    (b, p)
                    for b, p in fetches.get(ins.action.package, ())
                    if 0 < ins.tick - b.tick <= MAX_TICKS
                    and abs((ins.wall - b.wall).total_seconds()) <= 120
                ]
                if len(candidates) != 1:
                    continue
                fetch, fp = candidates[0]
                if not fetch.action.risky:
                    continue
                if (
                    fp[2]
                    and ip[2]
                    and any(a is not None and b is not None and a != b for a, b in zip(fp[2], ip[2]))
                ):
                    continue
                episode = ("camflow-package", fetch.record)
                effects = g.io.get(PurePosixPath(ins.action.package).name, ())
                pairs = [
                    (w, r)
                    for w in effects
                    for r in effects
                    if w[0] == "write"
                    and r[0] == "read"
                    and not any(not x or x in g.conflicts for x in (*w[5], *r[5]))
                    and fetch.tick <= w[3] < ins.tick <= r[3]
                    and g.descends(w[2], fp[3])
                    and g.descends(r[2], ip[3])
                    and g.descends(r[1], w[1])
                ]
                file_proof = (
                    ((pairs[0][0][4], "write"), (pairs[0][1][4], "read")) if len(pairs) == 1 else ()
                )
                for ev, proof in ((fetch, fp), (ins, ip)):
                    if ev.record in emitted:
                        continue
                    emitted.add(ev.record)
                    note = (
                        "Contiguous argv entities share a kernel tick. Execution is unverified."
                        if proof[0] == "partial"
                        else (
                            "Directed argument edges identify one versioned process memory. Executable identity is unverified."
                            if proof[0] == "linked"
                            else "Directed edges bind the arguments to process memory and a matching named executable."
                        )
                    )
                    role = (
                        "download arguments"
                        if ev.action.role == "fetch"
                        else "local installation arguments"
                    )
                    target = ev.action.package
                    program = ev.action.program
                    if ev.action.wrapper:
                        program = "sudo argv requesting " + program
                        note += " sudo names the requested program. Child execution is unverified."
                    if ev.action.role == "fetch":
                        target = ev.action.origin + "/" + target.rsplit("/", 1)[-1]
                    note += f" Kernel jiffies {ev.tick}. " + (
                        "A write and read resolve to both processes and the same file lineage."
                        if file_proof
                        else "The package spelling matches; file identity is unverified."
                    )
                    verified = [*proof[1], *((ref, "argv") for ref in ev.declarations), *file_proof]
                    others = tuple(dict.fromkeys(x for x, _ in verified if x != ev.record))
                    row = Observation(
                        ev.record,
                        None,
                        "camflow",
                        machine,
                        "audit",
                        (program, role),
                        (),
                        (),
                        [],
                        host_identity=machine,
                        operation=role,
                        review_only=True,
                        review_group=episode,
                        review_role="camflow-package-review",
                        review_note=note,
                        review_activity=(program + " " + role, target),
                        witnesses=others,
                    )
                    row.review_signals.append(
                        (
                            "",
                            80 if proof[0] == "exec" else 72,
                            "source-scoped-package-provenance-review",
                        )
                    )
                    rows.append(row)
                    for record, relation in verified:
                        if record in emitted:
                            continue
                        emitted.add(record)
                        observations = {
                            "arg": "Allowed directed link from argument to the same process memory.",
                            "exec": "Allowed directed link from executable entity to process memory.",
                            "argv": "Partial native argument declaration, resolved through the same process memory.",
                            "write": "The original task wrote the file bound to the later installer's read.",
                            "read": "The installation task read the file version descended from the earlier write.",
                        }
                        rows.append(
                            Observation(
                                record,
                                None,
                                "camflow",
                                machine,
                                "audit",
                                ("PROV " + relation, role),
                                (),
                                (),
                                [],
                                host_identity=machine,
                                operation=relation,
                                review_only=True,
                                review_group=episode,
                                review_role="camflow-directed-evidence",
                                review_note=observations[relation],
                                witnesses=(ev.record,),
                            )
                        )

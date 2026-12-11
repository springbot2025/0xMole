"""Correlate an opaque Python execution request with an observed service child and IP connection."""
import ast
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
import re
import shlex


PYTHON = re.compile(r"(?:/(?:usr/)?bin/)?python(?:[23](?:\.\d{1,2})?)?")
SHELL = {p + s for p in ("/usr/bin/", "/bin/") for s in ("bash", "sh", "dash")}
WORKER = re.compile(r"/(?:usr/)?sbin/(?:httpd|apache2|nginx|php-fpm(?:[0-9.]+)?)")
PY = PYTHON.pattern
LOOKUP = rf"(?:which|command\s+-v)\s+{PY}"
SINK = re.compile(rf"\|\s*(?:exec\s+)?(?:{PY}|\$\(\s*{LOOKUP}(?:\s*\|\|\s*{LOOKUP}){{0,3}}\s*\))\s+-\s*$")
DECODERS = {"base64.b64decode", "base64.urlsafe_b64decode", "binascii.a2b_base64", "bytes.fromhex"}
WRAPPERS = {"zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress",
            "marshal.loads", "codecs.decode", "codecs.encode"}


def _name(node, aliases):
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return _name(node.value, aliases) + "." + node.attr
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "__import__"
            and len(node.args) == 1 and not node.keywords and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)):
        return node.args[0].value
    return ""


def _encoded_literal(node, aliases, decoded=False):
    if isinstance(node, ast.Constant):
        return decoded and isinstance(node.value, (str, bytes)) and len(node.value) >= 32
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        return _encoded_literal(node.value, aliases, decoded)
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and node.slice.value == 0:
        transform = node.value
        if isinstance(transform, ast.Call) and len(transform.args) == 1 and not transform.keywords:
            lookup = transform.func
            if (isinstance(lookup, ast.Call) and _name(lookup.func, aliases) == "codecs.getencoder"
                    and len(lookup.args) == 1 and isinstance(lookup.args[0], ast.Constant)
                    and lookup.args[0].value in {"utf-8", "ascii"}):
                return _encoded_literal(transform.args[0], aliases, decoded)
    if isinstance(node, ast.Call) and not node.keywords:
        name = _name(node.func, aliases)
        if node.args and name in DECODERS | WRAPPERS:
            return _encoded_literal(node.args[0], aliases, decoded or name in DECODERS)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"encode", "decode"}:
            return _encoded_literal(node.func.value, aliases, decoded)
    return False


def _same_python(image, requested):
    if not PYTHON.fullmatch(requested):
        return False
    version = lambda path: path.rsplit("/", 1)[-1][len("python"):].split(".", 1)[0]
    return not version(requested) or not version(image) or version(requested) == version(image)


def opaque_execution(source):
    if not isinstance(source, str) or not 40 <= len(source) <= 6000 or not any(s in source for s in ("exec", "eval")):
        return False
    try:
        tree = ast.parse(source.strip())
        if sum(1 for _ in ast.walk(tree)) > 180 or not tree.body:
            return False
        aliases = {}
        for statement in tree.body[:-1]:
            if isinstance(statement, ast.Import):
                aliases.update({n.asname or n.name: n.name for n in statement.names})
            elif isinstance(statement, ast.ImportFrom) and not statement.level and statement.module:
                aliases.update({n.asname or n.name: statement.module + "." + n.name for n in statement.names})
            else:
                return False
        expr = tree.body[-1]
        return (isinstance(expr, ast.Expr) and isinstance(expr.value, ast.Call)
                and _name(expr.value.func, aliases) in {"exec", "eval", "builtins.exec", "builtins.eval"}
                and len(expr.value.args) == 1 and not expr.value.keywords
                and _encoded_literal(expr.value.args[0], aliases))
    except (SyntaxError, ValueError, RecursionError):
        return False


def feeds_python(script):
    if len(script) > 10000 or "exec" not in script and "eval" not in script or not (sink := SINK.search(script)):
        return False
    prefix = script[:sink.start()]
    quote, escaped, start = "", False, 0
    for i, char in enumerate(prefix):
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in {"'", '"'}:
            quote = char
        elif char == ";":
            start = i + 1
        elif char in "&|$()<>#\r\n`":
            return False
    if escaped or quote:
        return False
    try:
        words = shlex.split(prefix[start:])
    except ValueError:
        return False
    return (len(words) == 2 and words[0] in {"echo", "/bin/echo", "/usr/bin/echo"}
            and opaque_execution(words[1]))


@dataclass(frozen=True, slots=True)
class Record:
    key: tuple
    ident: str
    syscall: str
    pid: str
    ppid: str
    image: str
    uid: str
    role: str

    @property
    def order(self):
        return int(self.key[4]) + int(self.key[5]) / 1e9, int(self.key[-1])


class ServiceExecution:
    def __init__(self):
        self.scopes = {}
        self.keys = set()
        self.total = 0

    def record(self, key, sys, parts):
        call, image, pid, ppid, auid, session, tty, result, euid = sys.data
        if (call not in {"exec", "connect"} or auid != session or auid != "4294967295" or result != "0"
                or tty not in {"(none)", "?"} or not euid.isdecimal() or not 0 < int(euid) < 65534):
            return
        role, ident = "", sys.ident
        py = image.startswith(("/bin/", "/usr/bin/")) and PYTHON.fullmatch(image)
        if call == "connect":
            if WORKER.fullmatch(image):
                role = "worker"
            elif py and len(parts["SOCKADDR"]) == 1 and parts["SOCKADDR"][0].data:
                role = "connected"
        elif py or image in SHELL:
            args = parts["EXECVE"]
            if len(args) == 1 and args[0].data:
                words = args[0].data
                ident = args[0].ident
                if py and _same_python(image, words[0]):
                    if words[1:] == ("-",):
                        role = "stdin"
                    elif len(words) == 3 and words[1] == "-c" and opaque_execution(words[2]):
                        role = "inline"
                elif (image in SHELL and len(words) == 3 and words[0].rsplit("/", 1)[-1] in {"sh", "bash", "dash"}
                      and words[1] == "-c" and feeds_python(words[2])):
                    role = "pipeline"
        if not role:
            return
        domain = key[:4]
        if domain not in self.scopes:
            if len(self.scopes) >= 64:
                return
            self.scopes[domain] = []
        group = self.scopes[domain]
        if group is None:
            return
        if len(group) >= 8192 or self.total >= 32768:
            self.total -= len(group)
            self.keys.difference_update(f.key for f in group)
            self.scopes[domain] = None
            return
        group.append(Record(key, ident, sys.ident, pid, ppid, image, euid, role))
        self.keys.add(key)
        self.total += 1

    def apply(self, rows, process_scopes, conflicts):
        from .detection import Observation
        by_id = {r.ident: r for r in rows}
        executions = defaultdict(dict)
        for scope, facts in self.scopes.items():
            table = process_scopes.get(scope)
            if not facts or not table or not any(f.role in {"pipeline", "inline"} for f in facts):
                continue
            table.prepare()
            by_pid = defaultdict(list)
            actions = {}
            for fact in sorted(facts, key=lambda f: f.order):
                if fact.key in conflicts or fact.key in table.conflicts:
                    continue
                by_pid[fact.pid, fact.role].append(fact)
                actions[fact.key] = fact
            for observed in actions.values():
                if observed.role != "connected":
                    continue
                launches = [q for q in table.by_pid.get(observed.pid, ()) if q.kind == "exec"
                            and q.order < observed.order and observed.order[0] - q.stamp <= 12]
                if not launches:
                    continue
                child = launches[-1]
                launch = actions.get(child.key)
                if (not launch or launch.role not in {"stdin", "inline"} or child.image != observed.image
                        or child.ppid != observed.ppid or child.uid != child.euid or child.euid != observed.uid
                        or not table.continuous(child, *observed.order)):
                    continue
                source = launch
                if launch.role == "stdin":
                    parent, _ = table.parent(child)
                    source = actions.get(parent.key) if parent and child.stamp - parent.stamp <= 5 else None
                    if not source or source.role != "pipeline" or source.uid != launch.uid:
                        continue
                workers = by_pid.get((source.ppid, "worker"), ())
                position = bisect_left(workers, source.order, key=lambda q: q.order)
                if not position:
                    continue
                worker = workers[position-1]
                if (source.order[0] - worker.order[0] > 8 or worker.uid != source.uid
                        or any(worker.order < p.order <= source.order and (p.kind in {"exec", "exit"}
                               or p.image != worker.image or p.uid != worker.uid or p.euid != worker.uid)
                               for p in table.by_pid.get(worker.pid, ()))
                        or any(worker.order < p.order <= source.order for p in table.births.get(worker.pid, ()))):
                    continue
                executions[scope].setdefault((child.uid, child.key), observed.order[0])
                for fact in (source, launch, observed):
                    for ident in dict.fromkeys((fact.ident, fact.syscall)):
                        if ident not in by_id:
                            host = scope[1]
                            by_id[ident] = Observation(ident, fact.order[0], "text", host.split(".")[0], "audit",
                                (fact.image, fact.role), (), (), [], host_identity=host, audit_event=fact.key,
                                operation=fact.role)
                            rows.append(by_id[ident])
                        row = by_id[ident]
                        row.review_only = False
                        row.review_activity = (fact.image, {"pipeline": "submitted encoded expression to interpreter",
                            "inline": "evaluated encoded expression", "stdin": "started with standard input",
                            "connected": "interpreter connected to an IP endpoint"}[fact.role])
                        # The connect is physical support for execution; its destination is not itself an attributed tactic.
                        signal = ("TA0002" if fact.role != "connected" else "", 89, "service-opaque-interpreter-with-connect")
                        if signal not in row.corroborated_signals:
                            row.corroborated_signals.append(signal)
        return executions

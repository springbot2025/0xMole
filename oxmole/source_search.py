"""Read original indexed records for a bounded, scene-local investigation."""
from __future__ import annotations

from bisect import insort
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from hashlib import blake2s
from time import monotonic
import re

from .detection import Observation
from .audit_context import AUDIT_LOG
from .event import ZEEK_LOGS, normalize, zeek_sensor
from .ecar_identity import _uuid


_active = ContextVar("investigation_source", default=None)
current_source = _active.get


@contextmanager
def use_source(source):
    token = _active.set(source)
    try:
        yield
    finally:
        _active.reset(token)


GENERIC = ("request_id", "transaction_id", "trace_id", "file_reference", "file_id",
           "message_id", "queue_id", "inode", "session_id")
NETWORK = ("connection_uid", "file_uid")
ENDPOINT = ("process_guid", "activity_guid", "logon_id")
FIELDS = frozenset(("auto", "record", "entity_uuid", "audit_event", *GENERIC, *NETWORK, *ENDPOINT))
TOKEN = re.compile(r"[A-Za-z0-9_.:@+-]{1,160}\Z", re.ASCII)
HEX = re.compile(r"(?:0x)?[0-9a-f]{1,16}\Z")
ACTION = frozenset(("open", "close", "create", "read", "write", "rename", "delete",
                    "start", "stop", "connect", "disconnect", "send", "receive",
                    "accept", "deny", "complete", "begin", "end", "upload", "download",
                    "process", "file", "flow", "thread", "shell", "module", "registry"))
STATUS = frozenset(("ok", "success", "failure", "failed", "denied", "allowed", "accepted",
                    "rejected", "pending", "closed", "completed", "error", "timeout"))
AUDIT = re.compile(r"^(?:node=([A-Za-z0-9_.-]{1,253}) )?type=([A-Z_0-9]{2,32}) "
                   r"msg=audit\(([0-9]{9,12}\.[0-9]{1,9}:[0-9]{1,12})\):(?:\s|$)")
AUDIT_NUMBER = re.compile(r"(?:^| )(argc|syscall|items|item|exit)=(-?[0-9]{1,12})(?= |$)")
SYSMON_ACTIONS = {"1": "process created", "3": "network connection", "5": "process terminated",
                  "7": "module loaded", "8": "remote thread created", "10": "process accessed",
                  "11": "file created", "13": "registry value set", "15": "file stream created",
                  "17": "named pipe created", "18": "named pipe connected", "22": "DNS query",
                  "23": "file deleted", "25": "process tampering", "26": "file deletion reported"}
# These limits apply across all lanes of one scene. A timed-out scan yields no partial set.
MAX_SCANS = 8
MAX_SECONDS = 16
MAX_MATCHES = 8


def _tokens(values):
    return tuple(dict.fromkeys(v for v in values if isinstance(v, str) and TOKEN.fullmatch(v)
                              and v.casefold() not in {"-", "0", "null", "none", "unknown", "n/a"}))


def _refs(event, record):
    f = event.fields
    if event.source == "zeek":
        result = {"connection_uid": _tokens([f.get("uid"), *f.get("conn_uids", "").split()]),
                  "file_uid": _tokens([f.get("fuid"), *f.get("cert_chain_fuids", "").split(),
                                       *f.get("client_cert_chain_fuids", "").split(),
                                       f.get("id") if event.path.endswith("/x509.json") else None])}
        scope = ("zeek", zeek_sensor(event))
    elif event.source in {"windows", "linux-sysmon"} and f.get("computer"):
        result = {}
        for field, names in (("process_guid", ("processguid", "sourceprocessguid", "targetprocessguid", "parentprocessguid")),
                             ("activity_guid", ("systemactivityid", "systemrelatedactivityid"))):
            result[field] = tuple(dict.fromkeys(v for k in names
                                  if (v := _uuid(f.get(k, "").strip("{}").lower()))))
        logons = [int(f[k], 16) for k in ("targetlogonid", "subjectlogonid", "logonid")
                  if k in f and f[k].startswith("0x") and HEX.fullmatch(f[k])]
        result["logon_id"] = tuple(dict.fromkeys(hex(n) for n in logons if n > 0x3e7))
        host = f["computer"].casefold()
        scope = (event.source, host, "" if "." in host else record["_source_path"].rpartition("/")[0])
    elif event.source == "ecar" and isinstance(record.get("hostname"), str):
        ids = [record.get("objectID"), record.get("actorID")]
        result = {"entity_uuid": tuple(dict.fromkeys(v for x in ids if isinstance(x, str)
                                                    and (v := _uuid(x.lower()))))}
        host = record["hostname"].casefold()
        scope = ("ecar", host, "" if "." in host else record["_source_path"].rpartition("/")[0])
    elif event.source == "json":
        # Native identifiers in an unknown schema are case-sensitive and file-scoped.
        result = {k: _tokens([str(record[k])]) for k in GENERIC if type(record.get(k)) in (int, str)}
        host = next((record[k] for k in ("hostname", "computer", "host_name", "host")
                     if isinstance(record.get(k), str)), "")
        # A nested host object cannot be treated as an anonymous shared namespace.
        if isinstance(record.get("host"), dict):
            hosts = record["host"]
            host = tuple(hosts.get(k) if isinstance(hosts.get(k), str) else "" for k in ("id","name","hostname"))
            if not any(host):
                return (), {}
        scope = ("json", record["_source_path"], host)
    elif (event.source in {"text", "syslog"} and AUDIT_LOG.fullmatch(event.path.rsplit("/", 1)[-1])
          and isinstance(record.get("raw_text"), str)):
        observed = AUDIT.match(record["raw_text"])
        if not observed:
            return (), {}
        boot = record.get("boot_id", "")
        if not isinstance(boot, str) or boot and not _uuid(boot.lower()):
            return (), {}
        scope = ("audit", record["_source_path"], observed[1] or "", boot.lower())
        result = {"audit_event": (observed[3],)}
    else:
        return (), {}
    return scope, {k: v for k, v in result.items() if v}


def _project(ident, event, record, file_no, number):
    """Only source-controlled field names, known enums and bounded numbers enter the packet."""
    f = event.fields
    kind = event.source
    if event.source == "zeek":
        stream = event.path.rsplit("/", 1)[-1].partition(".")[0]
        kind = stream if stream in ZEEK_LOGS else "zeek"
    elif event.event_id and re.fullmatch(r"[0-9]{1,6}", event.event_id):
        kind = "event " + event.event_id
    elif event.object_type in ACTION:
        kind = event.object_type
    elif event.source in {"text", "syslog"} and isinstance(record.get("raw_text"), str):
        audited = AUDIT.match(record["raw_text"])
        if audited and audited[2] in {"SYSCALL", "CWD", "PATH", "EXECVE", "PROCTITLE", "EOE",
                                      "USER_CMD", "SOCKADDR", "USER_AUTH", "USER_LOGIN"}:
            kind = "audit " + audited[2]
    scope, fields = _refs(event, record)
    words = []
    action = (event.action or f.get("operation", "")).lower()
    if action in ACTION:
        words.append(action)
    if f.get("provider") in {"microsoft-windows-sysmon", "linux-sysmon"} and event.event_id in SYSMON_ACTIONS:
        words.append(SYSMON_ACTIONS[event.event_id])
    # Distinguish the source and target of the operation without sending private paths or identifiers.
    for key in ("image", "sourceimage", "targetimage", "imageloaded", "targetfilename", "targetobject",
                "objectname", "pipename", "file_path", "image_path", "actorid", "objectid"):
        value = f.get(key)
        if value and 0 < len(value) <= 1024 and value not in {"-", "null"}:
            word = blake2s(repr((scope, value)).encode("utf8", "replace"), digest_size=8).hexdigest()
            words.append(key + "#" + word)
    for key in ("sourceport", "destinationport", "id.orig_p", "id.resp_p"):
        port = f.get(key, "")
        if port.isascii() and port.isdecimal() and len(port) <= 5 and 0 < int(port) <= 65535:
            words.append(key + "=" + port)
    for name in ("status", "result", "outcome", "status_code", "rcode", "orig_bytes",
                 "resp_bytes", "seen_bytes", "total_bytes"):
        value = f.get(name, "")
        if value in STATUS or re.fullmatch(r"[0-9]{1,16}", value):
            words.append(name + "=" + value)
    stamp = event.timestamp
    if scope and scope[0] == "audit":
        raw = record["raw_text"]
        # Free-form arguments and the proctitle can contain command lines or credentials.
        words.extend(k + "=" + v for k, v in AUDIT_NUMBER.findall(raw[:4096])[:5])
        if kind == "audit CWD":
            cwd = re.search(r'(?:^| )cwd="(/[^"\r\n]{0,1023})"(?: |$)', raw[:4096])
            if cwd:
                words.append("cwd#" + blake2s(cwd[1].encode("utf8","replace"), digest_size=8).hexdigest())
        stamp = float(fields["audit_event"][0].partition(":")[0])
    if stamp is not None and stamp < 315532800:
        stamp = None
    row = Observation(ident, stamp, event.source, "", kind, (kind, " ".join(words)),
                      (), (), [], review_only=True, review_role="source-readback")
    location = {"file": f"f{file_no}", "record": number, "fields": list(fields)}
    return SourceRecord(row, scope, fields, location)


@dataclass(slots=True)
class SourceRecord:
    row: Observation
    scope: tuple
    fields: dict
    location: dict


class SceneSource:
    """Share the runner's validated archive index. Files are opened only for an actual request."""

    def __init__(self):
        self.files = []
        self.records = {}
        self.cache = {}
        self.scans = 0
        self.seconds = 0.0
        self.timeouts = 0
        self.read_rows = 0

    def attach(self, grouped, paths, reader):
        self.reader = reader
        self.files = [(paths[key][0], paths[key][1], grouped[key]) for key in sorted(grouped)]

    def _indexed(self, file_no, stop, *, only_id=None, exclude=(), deadline):
        path, source, positions = self.files[file_no - 1]
        entries = iter(positions)
        entry = next(entries, None)
        with closing(self.reader(path)) as stream:
            for number, record in enumerate(stream, 1):
                if number % 128 == 1 and monotonic() >= deadline:
                    raise TimeoutError
                while entry and entry[0] == number:
                    ident = entry[1]
                    if (only_id is None or ident == only_id) and ident not in exclude:
                        record["_source_path"] = source
                        self.read_rows += 1
                        yield ident, number, record
                    entry = next(entries, None)
                if not entry or number >= stop:
                    break

    def _original(self, ident, deadline):
        if ident in self.records:
            return self.records[ident]
        for file_no, (_, _, positions) in enumerate(self.files, 1):
            if monotonic() >= deadline:
                raise TimeoutError
            number = next((n for n, value in positions if value == ident), None)
            if number is None:
                continue
            with closing(self._indexed(file_no, number, only_id=ident, deadline=deadline)) as stream:
                for _, _, record in stream:
                    item = _project(ident, normalize(record), record, file_no, number)
                    self.records[ident] = item
                    return item
        return None

    def _search(self, root, field, retained, known, deadline):
        fields = root.fields if field == "auto" else {field: root.fields.get(field, ())}
        wanted = {key: set(values) for key, values in fields.items() if values}
        if not wanted:
            return []
        zeek_values = {}
        if root.scope[0] == "zeek":
            for key, names in (("connection_uid", ("uid", "conn_uids")),
                               ("file_uid", ("fuid", "id", "cert_chain_fuids", "client_cert_chain_fuids"))):
                if key in wanted:
                    zeek_values.update(dict.fromkeys(names, wanted[key]))
        file_no = int(root.location["file"][1:])
        origin = self.files[file_no - 1][1]
        directory = origin.rpartition("/")[0]
        best = []
        for i, (_, source, positions) in enumerate(self.files, 1):
            if root.scope[0] in {"json", "audit"} and source != origin:
                continue
            if (root.scope[0] == "zeek" or root.scope[-1] == directory) and source.rpartition("/")[0] != directory:
                continue
            if not positions:
                continue
            previous = None
            with closing(self._indexed(i, positions[-1][0], exclude=known, deadline=deadline)) as stream:
                for ident, number, record in stream:
                    if number == previous or (i == file_no and number == root.location["record"]):
                        continue
                    previous = number
                    collected = ident in retained
                    if collected and len(best) == MAX_MATCHES and not best[-1][0][0]:
                        continue
                    # GUIDs and hexadecimal logon identifiers appear literally in the XML payload.
                    raw = record.get("raw_text")
                    if root.scope[0] in {"windows", "linux-sysmon"} and isinstance(raw, str) and "&#" not in raw:
                        lower = raw.lower()
                        if not any((v[2:] if k == "logon_id" else v) in lower
                                   for k, values in wanted.items() for v in values):
                            continue
                    if root.scope[0] == "json" and not any(
                            type(record.get(k)) in (str, int) and str(record[k]) in values
                            for k, values in wanted.items()):
                        continue
                    if zeek_values and "properties" not in record:
                        # Avoid normalizing every flow in busy captures. Full sensor and field
                        # checks below still decide whether an indexed record is a match.
                        found = False
                        for name, raw_value in record.items():
                            values = zeek_values.get(name.casefold())
                            if values:
                                parts = raw_value.split() if isinstance(raw_value, str) else raw_value
                                if isinstance(parts, list) and any(isinstance(v, str) and v in values for v in parts[:20]):
                                    found = True
                                    break
                        if not found:
                            continue
                    event = normalize(record)
                    scope, refs = _refs(event, record)
                    if scope != root.scope:
                        continue
                    matched = [k for k, values in wanted.items() if values.intersection(refs.get(k, ()))]
                    if not matched:
                        continue
                    delta = abs(root.row.timestamp - event.timestamp) if root.row.timestamp and event.timestamp else float("inf")
                    rank = (collected, all(k in {"session_id", "logon_id"} for k in matched),
                            delta, source, number, ident)
                    if len(best) == MAX_MATCHES and rank >= best[-1][0]:
                        continue
                    item = _project(ident, event, record, i, number)
                    insort(best, (rank, item, matched), key=lambda hit: hit[0])
                    del best[MAX_MATCHES:]
        if monotonic() >= deadline:
            raise TimeoutError
        return [(item, matched) for _, item, matched in best]

    def query(self, ident, field, retained, deadline, *, known=()):
        key = (ident, field, frozenset(known) if field != "record" else ())
        if key in self.cache:
            return self.cache[key]
        if (field not in FIELDS or self.scans >= MAX_SCANS or self.seconds >= MAX_SECONDS
                or monotonic() >= deadline):
            return []
        start = monotonic()
        stop = min(deadline, start + MAX_SECONDS - self.seconds)
        self.scans += 1
        try:
            root = self._original(ident, stop)
            if root is None:
                return []
            if field == "record":
                hits = [(root, [])]
            else:
                hits = self._search(root, field, retained, known, stop)
            self.cache[key] = hits
            for item, _ in hits:
                self.records[item.row.ident] = item
            return hits
        except TimeoutError:
            self.timeouts += 1
            return []
        except (OSError, UnicodeError, ValueError):
            return []
        finally:
            self.seconds += monotonic() - start

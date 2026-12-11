"""Keep a bounded, read-only view of original records that no behavior-specific collector retained."""

from collections import defaultdict
from datetime import datetime
from hashlib import blake2s
from heapq import heappush, heapreplace, nsmallest
import re


WORD = re.compile(r"[a-z][a-z0-9_.:-]{0,45}\Z", re.I)
SCHEMA_KEY = re.compile(r"[a-z][a-z0-9_.:-]{0,39}\Z", re.I)
PRIVATE_KEY = re.compile(r"(?:passw|secret|token|auth.?key|cookie|label|ground.?truth|evil|malicious|"
                         r"attack.?stage|verdict|annotation|^sk-|^sus$|^raw_|message.?body|^body$|^payload$)", re.I)
OBJECT_KEYS = {"inode", "ino", "file_reference", "parent_file_reference", "file_id", "objectid",
               "message_id", "queue_id", "trace_id", "session_id", "transaction_id", "request_id"}
DATE = re.compile(r"^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[,.]\d{1,6})?)\s*(Z|[+-]\d\d:?\d\d)\b")
LOG_ACTION = re.compile(r"(?i)\b(received event|completed|failed|accepted|denied|renamed|"
                        r"created|deleted|uploaded|downloaded|connected|disconnected|mounted|unmounted)\b")
SYSLOG = re.compile(r"^(?:<\d{1,3}>)?(?P<local>[A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d)"
                    r"\s+(?P<host>[\w.-]{1,120})\s+(?P<program>[\w./-]{1,80})(?:\[(?P<pid>\d+)\])?:\s+")
SERVICE_ACTION = re.compile(r"\b(session opened|session closed|invalid user|authentication failure|"
                            r"listening on|starting|started|stopping|stopped|reloaded|refused|"
                            r"denied|accepted|failed)\b",re.I)
KEYVALUE = re.compile(r"""(?i)\b(ino|inode|file_id|queue_id|message_id|pid|session_id)=['"]?([\w.-]{1,80})""")


def _alias(key, value):
    return key + "#" + blake2s(str(value).encode("utf-8", "replace"), digest_size=8).hexdigest()


def _safe_word(value):
    return value.lower() if isinstance(value,str) and WORD.fullmatch(value) else ""


def _shape(record):
    """Expose original column names, never arbitrary free text, truth fields or embedded payloads."""
    def allowed(key):
        return isinstance(key,str) and SCHEMA_KEY.fullmatch(key) and not PRIVATE_KEY.search(key)
    keys = nsmallest(24, (key for key in record if allowed(key)), key=str.casefold)
    if len(keys) == 1 and isinstance(record[keys[0]],dict):
        wrapped = record[keys[0]]
        children = nsmallest(6,(key for key in wrapped if allowed(key)), key=str.casefold)
        return [keys[0].casefold(), *(key.casefold() for key in children)]
    return [key.casefold() for key in keys]


def _schema(e, record):
    f = e.fields
    if e.source == "windows":
        issuer = f.get("provider","")
        if not issuer or not e.event_id.isdecimal() or not f.get("channel") or e.timestamp is None:
            return
        attributes = [("computer",f.get("computer")),("process",e.image),("file",e.target),
                      ("user",e.user),("object",f.get("objectname")),("device",f.get("data"))]
        title, action, stamp = issuer[:70], "event "+e.event_id, e.timestamp
    elif e.source in {"json","zeek"}:
        name = next((w for k in ("eventname","action","operation","type") if (w:=_safe_word(f.get(k)))), "")
        reasons = record.get("reason")
        if not name and isinstance(reasons,list):
            name = " ".join(v for v in map(_safe_word,reasons[:4]) if v)
        if name:
            title, action = "Structured event", name
        else:
            keys = _shape(record)
            if len(keys) < 2:
                return
            title, action = "Structured columns " + ", ".join(keys[:7]), "recorded fields"
        attributes = [(k,f.get(k)) for k in ("hostname","processid","parentprocessid","userid",
                      "mountnamespace","file_name",*sorted(OBJECT_KEYS))]
        stamp = e.timestamp
        raw_stamp = record.get("timestamp")
        numeric_clock = (isinstance(raw_stamp, (float, int)) or
                         isinstance(raw_stamp, str) and re.fullmatch(r"\d{1,12}(?:\.\d+)?", raw_stamp))
        if numeric_clock and (stamp is None or stamp < 315532800):
            # A boot-relative clock is not a calendar date for a cross-source join.
            stamp = None
            action += " (source-relative clock)"
    elif e.source == "web":
        method, code = f.get("method",""), f.get("status_code","")
        if method not in {"get","post","head","put","patch","delete","options","connect"} or not re.fullmatch(r"[1-5]\d\d", code):
            return
        title,action,stamp = "HTTP access",f"{method.upper()} status={code}",e.timestamp
        attributes = [("request_path",f.get("uri","").partition("?")[0]),("client",e.src_ip)]
    elif e.source in {"text","syslog"}:
        raw = record.get("raw_text","")
        if not isinstance(raw,str) or len(raw)>8192:
            return
        local = SYSLOG.match(raw) if e.source == "syslog" else None
        if local:
            observed = SERVICE_ACTION.search(raw[local.end():])
            program = local["program"].rsplit("/",1)[-1].lower()
            if not observed or not _safe_word(program):
                return
            return ("Syslog "+program, observed[0].lower()+" (local clock)",
                    (_alias("source_host",local["host"]),), None)
        at=DATE.match(raw)
        if not at:
            return
        what = LOG_ACTION.search(raw[at.end():])
        if not what:
            return
        try:
            stamp = datetime.fromisoformat(at[1].replace(",",".")+at[2].replace("Z","+00:00")).timestamp()
        except (ValueError, OSError, OverflowError):
            return
        title, action = "Application log", what[1].lower()
        attributes = KEYVALUE.findall(raw)[:6]
    else:
        return
    handles = tuple(_alias(k,v) for k,v in attributes if isinstance(v,str) and 0<len(v)<=512)
    return title, action, handles, stamp


class ReviewObservations:
    def __init__(self):
        self.groups = {}
        self.priorities = defaultdict(list)

    def feed(self, ident, event, record):
        view = _schema(event,record)
        if view is None:
            return
        title, action, handles, stamp = view
        scope = event.fields.get("computer") or event.fields.get("hostname") or event.path.rpartition("/")[0]
        key = (scope, event.source, title, action)
        if key not in self.groups:
            # A high-volume schema cannot fill another schema's allotment.
            # A stable content sample avoids making archive order a signal.
            family = event.source if event.source in {"windows", "json", "zeek"} else "application"
            heap = self.priorities[family]
            priority = int.from_bytes(blake2s(repr(key).encode("utf-8", "replace"), digest_size=8).digest(), "big")
            entry = -priority, key
            if len(heap) == 64:
                if entry <= heap[0]:
                    return
                _, removed = heapreplace(heap, entry)
                del self.groups[removed]
            else:
                heappush(heap, entry)
            self.groups[key] = []
        observations = self.groups[key]
        original = record.get("_source_path")
        origin = original if isinstance(original,str) and 0<len(original)<=1024 else ""
        item = (ident, stamp, event.host, handles, origin)
        observations.append(item)
        if len(observations) > 4:
            observations.sort(key=lambda x: (x[1] is None, x[1] or 0, x[3], x[0]))
            del observations[2]

    def apply(self, rows):
        if not self.groups:
            return
        from .detection import Observation
        retained = {r.ident for r in rows}
        for (scope, source, title, action), entries in self.groups.items():
            for ident, stamp, host, handles, origin in entries:
                if ident in retained:
                    continue
                references = tuple(("native-reference",scope,origin,h) for h in handles
                                   if origin and h.partition("#")[0] in OBJECT_KEYS)
                rows.append(Observation(ident, stamp, source, host, "unclassified", (title, action),
                            (), (), [], review_only=True, host_identity=scope,
                            review_keys=references,
                            review_activity=(title, " ".join((action,*handles))),
                            operation=action, review_role="source-observation"))

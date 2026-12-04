"""Official record positioning, minimal field mapping, and a SQLite evidence store."""
from __future__ import annotations

import json
import re
import sqlite3
import sys
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from ..domain import Event
from . import official_reader


_PAM_ACCOUNT = re.compile(r"session (?:opened|closed) for user ([^\s(]+)")
_LOGIN_SESSION = re.compile(r"New session (\S+) of user (\S+?)\.?$")
_SSH_AUTH = re.compile(r"^(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+) port \d+")
_AUDIT_RECORD = re.compile(r"^type=(\w+) msg=audit\(([\d.]+):(\d+)\):")
_AUDIT_FIELD = re.compile(r"""(?<![\w-])(\w+)=(?:"([^"]*)"|'([^']*)'|([^\s'"]+))""")
_AUDIT_ALIASES = {
    "terminal": "Terminal", "auid": "AuditUserId", "uid": "Uid", "ses": "AuditSession",
    "res": "Outcome", "pid": "ProcessId", "exe": "Image", "comm": "AuditCommand",
    "addr": "SourceIp", "acct": "User", "success": "AuditSuccess",
    "euid": "AuditEffectiveUid", "cmd": "AuditRequestedCommand", "tty": "Terminal",
    "ppid": "ParentProcessId",
}
_WEB_ACCESS = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "([^\"]*)" (\d{3})')


def _timestamp(value) -> str | None:
    try:
        if isinstance(value, (int, float)):
            stamp = datetime.fromtimestamp(value, timezone.utc)
        elif isinstance(value, str):
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        else:
            return None
        return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z") if stamp.tzinfo else None
    except (ValueError, OverflowError, OSError):
        return None


def _text(value) -> str | None:
    return value if isinstance(value, str) and value not in ("", "-") else None


def _identifier(value) -> str | None:
    if isinstance(value, int):
        return str(value) if value > 0 else None
    value = _text(value)
    if value is None or value in ("0", "0x0", "{00000000-0000-0000-0000-000000000000}",
                                  "00000000-0000-0000-0000-000000000000"):
        return None
    return value


def _log_filename(path: Path) -> str:
    if path.suffix[1:].isdigit() and path.stem.endswith(".log"):
        return path.stem
    return path.name


def _fields(record: dict, location: str) -> dict:
    path = Path(location)
    suffix = path.suffix or location
    flat = {k: v for k, v in record.items()
            if k != "raw_text" and isinstance(v, (str, int, float, bool, type(None)))}
    if suffix == ".xml":
        element = ET.fromstring(record["raw_text"])
        system = element.find("{*}System")
        data = element.find("{*}EventData")
        if system is None or not system.findtext("{*}EventID"):
            raise ValueError("Windows event has no System/EventID")
        flat = {child.get("Name"): child.text or "" for child in data if child.get("Name")} if data is not None else {}
        event_id, channel = int(system.findtext("{*}EventID")), system.findtext("{*}Channel")
        flat.update(EventID=event_id, Computer=system.findtext("{*}Computer"), Channel=channel,
                    SourceType="sysmon" if "sysmon" in (channel or "").lower() else "windows_security")
        created = system.find("{*}TimeCreated")
        flat["UtcTime"] = created.get("SystemTime") if created is not None else None
        aliases = {
            "Image": flat.get("Image") or flat.get("NewProcessName") or flat.get("Application") or flat.get("ProcessName"),
            "ParentImage": flat.get("ParentImage") or flat.get("ParentProcessName"),
            "ProcessId": flat.get("NewProcessId") if event_id == 4688 else flat.get("ProcessId") or flat.get("ProcessID"),
            "ParentProcessId": flat.get("ProcessId") if event_id == 4688 else flat.get("ParentProcessId"),
            "User": flat.get("User") or _text(flat.get("TargetUserName")) or flat.get("SubjectUserName"),
            "UserSid": _text(flat.get("TargetUserSid")) or flat.get("SubjectUserSid"),
            "UserDomain": _text(flat.get("TargetDomainName")) or flat.get("SubjectDomainName"),
            "LogonId": _identifier(flat.get("LogonId")) or _identifier(flat.get("TargetLogonId")) or flat.get("SubjectLogonId"),
            "SourceIp": flat.get("SourceIp") or flat.get("SourceAddress") or flat.get("IpAddress"),
            "SourcePort": flat.get("SourcePort") or flat.get("IpPort"),
            "DestinationIp": flat.get("DestinationIp") or flat.get("DestAddress"),
            "DestinationPort": flat.get("DestinationPort") or flat.get("DestPort"),
        }
        flat.update(aliases)
        if event_id == 4663 and flat.get("ObjectType") == "File":
            flat["FilePath"] = flat.get("ObjectName")
    elif "timestamp_ms" in record:
        properties = record.get("properties", {})
        obj, action = record.get("object"), record.get("action")
        # Keep previously converted SAGA records compatible with the explicit actions.
        relation = record.get("saga_relation")
        if obj == "PROCESS" and action == "CREATE" and relation == "Process Start":
            action = "START"
        elif obj == "FILE" and action == "QUERY" and relation == "QueryDirectory":
            action = "QUERY_DIRECTORY"
        process_create = obj == "PROCESS" and action == "CREATE"
        process_start = obj == "PROCESS" and action == "START"
        process_end = obj == "PROCESS" and action == "TERMINATE"
        flow = obj == "FLOW" and action == "CONNECT"
        shell = obj == "SHELL" and action == "COMMAND"
        stamp = record["timestamp_ms"]
        flat.update(SourceType="ecar", Computer=record.get("hostname"), action=action,
                    UtcTime=_timestamp(stamp / 1000) if isinstance(stamp, (int, float)) else None,
                    EventID=1 if process_create else 5 if process_end else 3 if flow else None,
                    CommandLine=properties.get("command_line") or (_text(properties.get("payload")) if shell else None),
                    Image=properties.get("image_path"),
                    ParentImage=properties.get("parent_image_path"),
                    User=record.get("principal"), ProcessId=record.get("pid"), ParentProcessId=record.get("ppid"),
                    LogonId=properties.get("logon_id"), LogonGuid=properties.get("logon_guid"),
                    SessionId=properties.get("session_id"), SessionType=properties.get("session_type"),
                    Outcome=properties.get("outcome"), SourceIp=properties.get("src_ip"),
                    SourcePort=properties.get("src_port"), Protocol=properties.get("protocol"),
                    TargetProcessGuid=properties.get("target_process_uuid"), FilePath=properties.get("file_path"),
                    DestinationIp=properties.get("dst_ip"), DestinationPort=properties.get("dst_port"))
        # For FLOW, objectID identifies the connection and actorID identifies its process.
        if obj == "REGISTRY":
            flat.update(RegistryKey=_text(properties.get("key")), RegistryValue=_text(properties.get("value")),
                        RegistryData=_text(properties.get("data")))
        elif shell:
            flat["ShellContext"] = _text(properties.get("context_info"))
        if process_create or process_start or process_end:
            flat["ProcessGuid"] = record.get("objectID")
        elif flow or shell or obj == "REGISTRY" or (obj == "FILE" and action == "QUERY_DIRECTORY"):
            flat["ProcessGuid"] = record.get("actorID")
        flat["ParentProcessGuid"] = record.get("actorID") if process_create else None
    elif "ts" in record:
        flat.update(SourceType="zeek", Sensor=path.parent.as_posix(), ZeekType=path.stem,
                    UtcTime=_timestamp(record["ts"]), Protocol=record.get("proto"),
                    SourceIp=record.get("id.orig_h"), SourcePort=record.get("id.orig_p"),
                    DestinationIp=record.get("id.resp_h"), DestinationPort=record.get("id.resp_p"))
        for field in ("conn_uids", "cert_chain_fuids", "cert_chain_fps", "client_cert_chain_fuids", "uids", "fuids", "tx_hosts", "rx_hosts"):
            if field in record:
                flat[field] = record[field]
    elif _log_filename(path) == "syslog.log":
        parts = record["raw_text"].split(maxsplit=7)
        flat["SourceType"] = "syslog"
        if len(parts) == 8 and re.fullmatch(r"<\d+>1", parts[0]):
            _, stamp, host, application, pid, _, _, message = parts
            flat.update(UtcTime=stamp, Computer=host, Application=application, ProcessId=pid, Message=message)
            if application == "auditd" and (audit := _AUDIT_RECORD.match(message)):
                flat.update(AuditType=audit[1], AuditTime=audit[2], AuditSerial=audit[3])
                extracted = {}
                for match in _AUDIT_FIELD.finditer(message, audit.end()):
                    value = match[2] or match[3] or match[4]
                    if alias := _AUDIT_ALIASES.get(match[1]):
                        extracted.setdefault(alias, value)
                    elif match[1] == "msg" and value:
                        for nested in _AUDIT_FIELD.finditer(value):
                            if alias := _AUDIT_ALIASES.get(nested[1]):
                                extracted.setdefault(alias, nested[2] or nested[3] or nested[4])
                flat.update(extracted)
            if application == "sshd" and (auth := _SSH_AUTH.match(message)):
                flat.update(User=auth[2], SourceIp=auth[3], SessionType="authentication",
                            Outcome="success" if auth[1] == "Accepted" else "failure")
            elif match := _LOGIN_SESSION.search(message):
                flat.update(SessionId=match[1], User=match[2], SessionType="open")
            elif match := _PAM_ACCOUNT.search(message):
                flat.update(User=match[1], SessionType="open" if "session opened" in message else "close")
    elif _log_filename(path) == "web_access.log":
        flat.update(SourceType="web", Computer=path.parent.name)
        if match := _WEB_ACCESS.match(record["raw_text"]):
            flat.update(SourceIp=match[1], User=match[2], Request=match[4], StatusCode=int(match[5]),
                        UtcTime=datetime.strptime(match[3], "%d/%b/%Y:%H:%M:%S %z").isoformat())
    elif suffix == ".bash_history":
        flat.update(SourceType="bash", Computer=path.parent.parent.name,
                    User=path.stem, CommandLine=record["raw_text"])
    return {key: value for key, value in flat.items() if value is not None}


def _event(physical_id: str, filepath: str, line: int, original: dict) -> Event:
    fields = _fields(original, filepath)
    host = _text(fields.get("Computer"))
    guid = _identifier(fields.get("ProcessGuid"))
    parent = _identifier(fields.get("ParentProcessGuid"))
    event_id, source = fields.get("EventID"), fields.get("SourceType")
    kind = {1: "process", 4688: "process", 3: "network", 5156: "network",
            5: "process_exit", 4689: "process_exit", 4624: "session", 4625: "session",
            4634: "session", 4647: "session"}.get(event_id, "other")
    if event_id == 4663 and fields.get("FilePath"):
        kind = "file"
    if source == "ecar":
        kind = {"USER_SESSION": "session", "FILE": "file", "MODULE": "module",
                "REGISTRY": "registry", "THREAD": "thread"}.get(fields.get("object"), kind)
        if fields.get("object") == "PROCESS":
            kind = {"OPEN": "process_access", "START": "process_start"}.get(fields.get("action"), kind)
        elif fields.get("object") == "SHELL" and fields.get("action") == "COMMAND":
            kind = "shell"
    elif source == "zeek":
        kind = {"conn": "network", "ssl": "tls", "x509": "certificate", "files": "network_file"}.get(
            fields["ZeekType"], fields["ZeekType"])
    elif source == "syslog":
        kind = "session" if fields.get("SessionType") else "syslog"
    elif source in ("bash", "web"):
        kind = source
    return Event(physical_id, filepath, line, _timestamp(fields.get("UtcTime") or original.get("timestamp")),
                 host, f"{host}:{guid}" if host and guid else None, f"{host}:{parent}" if host and parent else None,
                 kind, _text(fields.get("CommandLine")), _text(fields.get("DestinationIp")), fields)


_REVIEW_FIELDS = (
    "AuditArgs", "EventID", "object", "action", "RegistryValue", "RegistryKey", "RegistryData",
    "ImageLoaded", "FilePath", "TargetFilename",
    "Image", "SourceImage", "TargetImage", "GrantedAccess", "ParentImage",
    "CommandLine", "AuditRequestedCommand", "ShellContext", "Request", "StatusCode", "method", "uri", "status_code",
    "query", "qtype_name", "QueryName", "QueryResults", "established", "server_name", "certificate.subject", "certificate.issuer",
    "service", "duration", "orig_bytes", "resp_bytes", "Message", "ProcessId", "ParentProcessId",
    "SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "Protocol",
    "User", "Uid", "AuditUserId", "AuditCommand", "Application", "Outcome", "AuditType", "AuditSession",
    "AccessMask", "SessionId", "LogonId", "Computer",
)
# Free-text fields that carry most of the behavior and deserve a longer excerpt.
_LONG_REVIEW_FIELDS = {"AuditArgs", "CommandLine", "AuditRequestedCommand", "Message", "Request", "RegistryData"}
_AUDIT_ARG = re.compile(r"""(?<![\w-])a(\d+)=(?:"([^"]*)"|(\S+))""")
_AUDIT_PROCTITLE = re.compile(r"(?<![\w-])proctitle=(?:\"([^\"]*)\"|(\S+))")
_HEX_TEXT = re.compile(r"(?:[0-9A-Fa-f]{2}){2,}")


def _audit_text(value: str | None) -> str | None:
    """Decode auditd hex-encoded strings; quoted or non-hex values are already literal."""
    if not value or not _HEX_TEXT.fullmatch(value):
        return value
    try:
        decoded = bytes.fromhex(value).decode("utf-8")
    except ValueError:
        return value
    decoded = decoded.replace("\x00", " ").strip()
    return decoded if decoded and decoded.isprintable() else value


def _audit_command(fields: dict) -> str | None:
    """Rebuild a readable command line from auditd EXECVE or PROCTITLE messages."""
    message = fields.get("Message")
    if not isinstance(message, str):
        return None
    if fields.get("AuditType") == "EXECVE":
        args = sorted(((int(m[1]), m[2] if m[2] is not None else _audit_text(m[3]))
                       for m in _AUDIT_ARG.finditer(message)), key=lambda item: item[0])
        return " ".join(arg for _, arg in args if arg) or None
    if fields.get("AuditType") == "PROCTITLE" and (match := _AUDIT_PROCTITLE.search(message)):
        return match[1] if match[1] is not None else _audit_text(match[2])
    return None


def event_review_summary(event: Event, *, max_bytes=640) -> str:
    """Format bounded review context from normalized fields, with evidence first."""
    fields = dict(event.raw)
    source = fields.get("SourceType") or Path(event.filepath).suffix.lstrip(".") or "unknown"
    parts = [f"source={source}", f"type={event.event_type}"]
    if event.timestamp:
        parts.append(f"time={event.timestamp[:19]}")
    if fields.get("AuditType"):
        if command := _audit_command(fields):
            fields["AuditArgs"] = command
        if requested := fields.get("AuditRequestedCommand"):
            fields["AuditRequestedCommand"] = _audit_text(str(requested))
    # A rebuilt command line already states what the raw audit message says; keep the raw text last.
    order = _REVIEW_FIELDS
    if "AuditArgs" in fields:
        order = tuple(f for f in _REVIEW_FIELDS if f != "Message") + ("Message",)
    for field in order:
        value = fields.get(field)
        if value is not None and value != "":
            limit = 240 if field in _LONG_REVIEW_FIELDS else 140
            excerpt = str(value).encode("utf-8", errors="replace")[:limit].decode("utf-8", errors="ignore")
            parts.append(f"{field}={excerpt}")
    return " | ".join(parts).encode("utf-8", errors="replace")[:max_bytes].decode("utf-8", errors="ignore")


def _references(event: Event):
    fields, host = event.raw, event.hostname
    for kind, value in (("parent_process", event.parent_process_key), ("user", fields.get("User")),
                        ("sid", fields.get("UserSid")), ("ip", fields.get("SourceIp")), ("ip", event.dst_ip)):
        if value := _text(value):
            yield kind, value
    if host:
        for kind, field in (("session", "SessionId"), ("logon", "LogonId"), ("logon_guid", "LogonGuid")):
            if value := _identifier(fields.get(field)):
                yield kind, f"{host}:{value}"
    if sensor := fields.get("Sensor"):
        for kind, keys in (("zeek_uid", ("uid", "conn_uids", "uids")),
                           ("zeek_fuid", ("fuid", "cert_chain_fuids", "client_cert_chain_fuids", "fuids"))):
            for key in keys:
                values = fields.get(key, ())
                for value in (values,) if isinstance(values, str) else values or ():
                    if _text(value):
                        yield kind, f"{sensor}:{value}"
        if fields["ZeekType"] in ("x509", "pe") and (value := _text(fields.get("id"))):
            yield "zeek_fuid", f"{sensor}:{value}"


class EventRepository:
    """Query a single scenario database using normalized events or original evidence."""

    def __init__(self, db_path: Path):
        self.db_path = db_path

    def get_evidence(self, physical_id: str) -> dict | None:
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute("SELECT event_json FROM events WHERE physical_id = ?", (physical_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def get_by_physical_id(self, physical_id: str) -> Event | None:
        record = self.get_evidence(physical_id)
        return _event(physical_id, record["filepath"], record["linenumber"], record["raw"]) if record else None

    def search(self, *, hostname=None, process_key=None, start=None, end=None, entity=None):
        """Filter by host, process, inclusive timestamp range, or an entity (kind, key)."""
        clauses, params = [], []
        for sql, value in (("hostname = ?", hostname), ("process_key = ?", process_key),
                           ("timestamp >= ?", start), ("timestamp <= ?", end)):
            if value is not None:
                clauses.append(sql)
                params.append(value)
        if entity is not None:
            clauses.append("physical_id IN (SELECT physical_id FROM event_entities WHERE kind = ? AND value = ?)")
            params.extend(entity)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with closing(sqlite3.connect(self.db_path)) as db:
            for pid, path, line, payload in db.execute(
                "SELECT physical_id, filepath, linenumber, event_json FROM events" + where +
                " ORDER BY timestamp, physical_id", params
            ):
                yield _event(pid, path, line, json.loads(payload)["raw"])

    def evidence_ids_at(self, filepath: str, linenumber: int) -> list[str]:
        """Return all indexed IDs for one physical location, including duplicate references."""
        with closing(sqlite3.connect(self.db_path)) as db:
            return [row[0] for row in db.execute(
                "SELECT physical_id FROM events WHERE filepath = ? AND linenumber = ? ORDER BY physical_id",
                (filepath, linenumber))]


def load_scenario(path: Path, db_path: Path | None = None) -> list[Event]:
    """Load events using the official reader and store evidence when a database is requested."""
    path = Path(path).resolve()
    grouped = {}
    for physical_id, entry in official_reader._iter_index(path / "Label_Index.json"):
        grouped.setdefault(entry["filepath"], []).append((physical_id, entry["linenumber"]))
    errors = []

    def read_events():
        for filepath, entries in grouped.items():
            target = official_reader._resolve_data_path({"filepath": filepath}, path / "data")
            suffix = target.suffix.lower()
            if suffix not in {".json", ".jsonl", ".xml", ".log", ".bash_history"} and not _log_filename(target).endswith(".log"):
                raise ValueError(f"unsupported log format: {filepath}")
            cache = {}  # Official whole-file caches are released at the next file.
            for physical_id, line in entries:
                if line < 1:
                    raise ValueError(f"invalid 1-based linenumber: {physical_id}")
                try:
                    original = official_reader._record_at(target, line, cache)
                    if suffix == ".jsonl":  # Official starter returns .jsonl records as text.
                        original = json.loads(original["raw_text"])
                    if not isinstance(original, dict):
                        raise ValueError("expected a JSON object")
                    event = _event(physical_id, filepath, line, original)
                except (ValueError, ET.ParseError) as error:
                    errors.append((physical_id, filepath, line, str(error)))
                    continue
                yield event, original
            cache.clear()

    if db_path is None:
        events = [event for event, _ in read_events()]
    else:
        events = _write_evidence(Path(db_path), read_events(), errors)
    if errors:
        print(f"[读取] {path.name} 有 {len(errors)} 条记录无法解析", file=sys.stderr)
        if db_path is not None:
            print("[读取] 详情见 SQLite 的 load_errors 表", file=sys.stderr)
        if not events:
            raise ValueError(f"{path.name} 没有可用记录")
    return events


def _write_evidence(db_path, records, errors):
    events = []

    def rows():
        for event, original in records:
            events.append(event)
            payload = json.dumps({**vars(event), "raw": original}, ensure_ascii=False)
            yield (event.physical_id, event.filepath, event.linenumber, event.timestamp,
                   event.hostname, event.process_key, event.event_type, payload)

    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute("CREATE TABLE IF NOT EXISTS events "
                           "(physical_id TEXT PRIMARY KEY, filepath TEXT NOT NULL, "
                           "linenumber INTEGER NOT NULL, timestamp TEXT, hostname TEXT, "
                           "process_key TEXT, event_type TEXT NOT NULL, event_json TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS event_entities "
                           "(kind TEXT, value TEXT, physical_id TEXT, PRIMARY KEY (kind, value, physical_id)) WITHOUT ROWID")
        connection.execute("CREATE TABLE IF NOT EXISTS load_errors "
                           "(physical_id TEXT PRIMARY KEY, filepath TEXT, linenumber INTEGER, reason TEXT)")
        connection.execute("DELETE FROM events")
        connection.execute("DELETE FROM event_entities")
        connection.execute("DELETE FROM load_errors")
        connection.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows())
        connection.executemany("INSERT OR IGNORE INTO event_entities VALUES (?, ?, ?)",
                               ((kind, key, event.physical_id) for event in events for kind, key in _references(event)))
        connection.executemany("INSERT INTO load_errors VALUES (?, ?, ?, ?)", errors)
        for name, columns in (("process", "process_key"), ("time", "timestamp"),
                              ("host", "hostname, timestamp"), ("location", "filepath, linenumber")):
            connection.execute(f"CREATE INDEX IF NOT EXISTS event_{name} ON events({columns})")
    return events

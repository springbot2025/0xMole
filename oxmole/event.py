"""Normalize supported log sources without changing their record IDs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import PurePosixPath
from xml.etree import ElementTree

from .native_web_auth import MISSING_REQUEST, ROTATED_AUTH, journal_message, receiver_message, ssh_identity, ssh_outcome
from .windows_json import windows_record
from .windows_clock import EventClock


ZEEK_LOGS = frozenset(
    {"conn", "dns", "http", "ssl", "files", "x509", "ocsp", "dhcp", "smtp",
     "pe", "ssh", "ntlm", "kerberos", "notice", "weird", "rdp", "smb_files","dce_rpc"}
)
HTTP_ACCESS = re.compile(
    r'^(?:(\S+)\s+)?(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+'
    r'HTTP/[\d.]+"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"\r\n]*)"\s+"([^"\r\n]*)")?(?:\s|$)', re.I
)
SYSLOG_TIMESTAMP = re.compile(r"^(?:<\d+>\d+\s+)?(\d{4}-\d{2}-\d{2}[tT ]\d{2}:\d{2}:\d{2}\S*)")
VHOST_ACCESS = re.compile(
    r'^(\S+) (\S+ \S+ \[[^\]]+\]) ([\w.:-]+) ("[^"\r\n]+" [1-5]\d\d (?:\d+|-) '
    r'"[^"\r\n]*" "[^"\r\n]*")(?: \d+ (?:\d+|-))?$'
)
SYSLOG_5424_HOST = re.compile(r"^<\d+>\d+\s+\S+\s+(\S+)\s")
SYSMON_SYSLOG = re.compile(
    r"^(?:(?:<[0-9]{1,3}>)?(?:[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]{8}|\d{4}-\d\d-\d\dT\S+)"
    r"\s+\S+\s+(?:sysmon|sysmonforlinux)(?:\[\d+\])?:\s*|"
    r"<\d{1,3}>1\s+\S+\s+\S+\s+(?:sysmon|sysmonforlinux)\s+(?:\d+|-)\s+\S+\s+-\s+)(?=<Event\b)",
    re.I,
)
MAX_FIELD = 8192
SHA256_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
FINGERPRINT_SEPARATOR = re.compile(r"[\s,]+")
ZEEK_IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,128}")
ZEEK_ID_FIELDS = {"uid", "fuid", "id", "conn_uids", "cert_chain_fuids", "client_cert_chain_fuids"}


@dataclass(slots=True)
class Event:
    source: str
    path: str
    text: str
    host: str
    command: str
    image: str
    parent: str
    user: str
    event_id: str
    action: str
    object_type: str
    timestamp: float | None
    src_ip: str
    dst_ip: str
    pid: str
    ppid: str
    process_guid: str
    parent_guid: str
    target: str
    fields: dict[str, str]


def _certificate_chain(value: object) -> str:
    if isinstance(value, str) and len(value) <= MAX_FIELD:
        parts = FINGERPRINT_SEPARATOR.split(value.strip(), maxsplit=20)
    elif isinstance(value, list):
        parts = value
    else:
        return ""
    if not 1 <= len(parts) <= 20:
        return ""
    # Preserve the server chain order. Dropping a malformed leading element
    # could misidentify an intermediate certificate as the server leaf.
    digests = [item.strip().casefold() if isinstance(item, str) and len(item) <= 128 else ""
               for item in parts]
    return " ".join(digests) if all(SHA256_FINGERPRINT.fullmatch(item) for item in digests) else ""


def _fields(record: dict, source: str) -> dict[str, str]:
    values = {}
    for key, value in record.items():
        if key.startswith("_") or key in {"raw_text", "properties"}:
            continue
        normalized = key.casefold()
        if source == "zeek" and normalized in ZEEK_ID_FIELDS:
            # These are opaque, case-sensitive identifiers, distinct from a hex digest.
            items = value if isinstance(value, list) else value.split() if isinstance(value, str) else ()
            if (0 < len(items) <= (20 if normalized.endswith("uids") else 1) and
                    all(isinstance(i, str) and ZEEK_IDENTIFIER.fullmatch(i) and
                        i.casefold() not in {"-", "null", "none"} for i in items)):
                values[normalized] = " ".join(items)
        elif source == "zeek" and normalized in {"cert_chain_fps", "client_cert_chain_fps"}:
            values[normalized] = _certificate_chain(value)
        elif source == "zeek" and normalized == "fingerprint":
            digest = value.strip().casefold() if isinstance(value, str) and len(value) <= 128 else ""
            values[normalized] = digest if SHA256_FINGERPRINT.fullmatch(digest) else ""
        elif isinstance(value, (str, int, float, bool)):
            values[key.casefold()] = str(value)[:MAX_FIELD].casefold()
        elif key in {"cert_chain_fuids", "client_cert_chain_fuids", "conn_uids",
                     "tx_hosts", "rx_hosts", "san.dns", "san.ip"} and isinstance(value, list):
            values[key.casefold()] = " ".join(str(item) for item in value[:20]).casefold()
    properties = record.get("properties")
    if isinstance(properties, dict):
        for key, value in properties.items():
            if isinstance(value, (str, int, float, bool)):
                values.setdefault(key.casefold(), str(value)[:MAX_FIELD].casefold())
    if source == "zeek":
        observer = record.get("observer")
        nested = (observer.get("name") or observer.get("hostname")) if isinstance(observer, dict) else None
        tag = next((record.get(k) for k in ("sensor_name", "sensor", "observer.name", "observer.hostname")
                    if isinstance(record.get(k), str) and record[k].strip()), nested)
        values["zeek_observer"] = tag.strip() if isinstance(tag, str) else ""
        values["zeek_directory"] = str(record.get("_source_path", "")).replace("\\", "/").rpartition("/")[0]
    return values


def zeek_sensor(event):
    """Keep captures in separate directories or tagged taps in separate namespaces."""
    directory = event.fields.get("zeek_directory", event.path.rpartition("/")[0])
    tag = event.fields.get("zeek_observer", "")
    return directory + "\0" + tag if tag else directory


def original_windows_command(record):
    """Read one original, case-sensitive command line from a native Windows event."""
    raw = record.get("raw_text")
    if raw is None and ("winlog" in record or "SourceModuleType" in record):
        value = windows_record(record)
        return value[1] if value else ""
    if not isinstance(raw, str) or len(raw) > 100000:
        return ""
    try:
        xml = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        return ""
    fields = [d.text or "" for d in xml.findall("./{*}EventData/{*}Data")
              if (d.get("Name") or "").casefold() == "commandline"]
    return fields[0] if len(fields) == 1 else ""


def _xml_fields(raw: str, *, source_values=None) -> tuple[str, dict[str, str]]:
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        return "windows", {}
    values = {}
    system = root.find("./{*}System")
    reserved = {"systemuserid", "systemactivityid", "systemrelatedactivityid", "executionprocessid", "systemkeywords"}
    if system is not None:
        for element in system:
            name = element.tag.rsplit("}", 1)[-1]
            if name == "Provider":
                values["provider"] = element.get("Name", "").casefold()
            elif name == "TimeCreated":
                values["systemtime"] = element.get("SystemTime", "").casefold()
            elif name == "Security" and element.get("UserID"):
                values["systemuserid"] = element.get("UserID")[:184].casefold()
            elif name == "Correlation":
                for attr, key in (("ActivityID", "systemactivityid"), ("RelatedActivityID", "systemrelatedactivityid")):
                    if element.get(attr):
                        values[key] = element.get(attr)[:64].casefold()
            elif name == "Keywords" and element.text:
                values["keywords"] = values["systemkeywords"] = element.text[:MAX_FIELD].casefold()
            elif not len(element) and element.text and name.casefold() not in reserved:
                values[name.casefold()] = element.text[:MAX_FIELD].casefold()
        reserved.update({"provider", "channel", "eventid", "computer", "systemtime", "eventrecordid"})
        if "systemkeywords" in values:
            reserved.add("keywords")
    linux = (values.get("provider") == "linux-sysmon" and
             values.get("channel") == "linux-sysmon/operational")
    for element in root.iter():
        name = element.tag.rsplit("}", 1)[-1]
        if name == "Provider" and "provider" not in reserved:
            values["provider"] = element.get("Name", "").casefold()
        elif name == "TimeCreated" and "systemtime" not in reserved:
            values["systemtime"] = element.get("SystemTime", "").casefold()
        elif name == "Data" and element.get("Name"):
            field = element.get("Name", "").casefold()
            if field not in reserved:
                value = (element.text or "")[:MAX_FIELD]
                values[field] = value if linux else value.casefold()
                if source_values is not None:
                    previous = source_values.get(field, value)
                    source_values[field] = value if previous == value and len(element.text or "") <= MAX_FIELD else None
        elif len(element) == 0 and element.text and name.casefold() not in reserved:
            values.setdefault(name.casefold(), element.text[:MAX_FIELD].casefold())
    execution = root.find("./{*}System/{*}Execution")
    if execution is not None and execution.get("ProcessID"):
        values["executionprocessid"] = execution.get("ProcessID", "")
    if source_values is not None and (system is None or any(
            len(system.findall("./{*}" + name)) != 1 for name in ("Channel", "EventID", "Computer", "Provider"))):
        source_values.clear()
    elif source_values is not None:
        # Only the System envelope establishes the source channel, provider and ID.
        for name in ("Channel", "EventID", "Computer", "Keywords"):
            value = system.findtext("./{*}" + name)
            if value:
                source_values[name.casefold()] = value[:MAX_FIELD]
        source_values.pop("provider_name", None)
        provider = system.find("./{*}Provider")
        if provider is not None and provider.get("Name"):
            source_values["provider_name"] = provider.get("Name")[:MAX_FIELD]
    return ("linux-sysmon" if linux else "windows"), values


@lru_cache(maxsize=2048)
def _structured_path(path):
    base, dot, extension = path.rpartition(".")
    name = base.rpartition("/")[2]
    if dot and extension in {"jsonl", "ndjson", "log"} and (name in ZEEK_LOGS or
            name == "ecar" and extension != "log"):
        return base + ".json"
    return path


@lru_cache(maxsize=2048)
def _classify(path: str) -> tuple[str, str]:
    parts = PurePosixPath(path).parts
    file = parts[-1] if parts else ""
    host = parts[1] if len(parts) >= 3 and parts[0] == "data" else ""
    if file.endswith(".xml"):
        return "windows", host
    if file == "ecar.json":
        return "ecar", host
    if file.endswith(".json") and file[:-5] in ZEEK_LOGS:
        return "zeek", ""
    if file.endswith((".json", ".jsonl", ".ndjson")):
        return "json", host
    if file.endswith(".bash_history"):
        return "bash", host
    if "syslog" in file or ROTATED_AUTH.fullmatch(file):
        return "syslog", host
    if "access" in file:
        return "web", host
    return "text", host


def _timestamp(value: str, milliseconds: bool = False) -> float | None:
    if not value:
        return None
    try:
        result = float(value) / (1000 if milliseconds else 1)
        return result if 0 < result < 10_000_000_000 else None
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(value.upper().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def _host(value: str) -> str:
    # The same host appears as a short name in eCAR and an FQDN in Windows.
    if not value or ":" in value or value.split(".")[0].isdigit():
        return value
    return value.lstrip("\\").split(".", 1)[0]


def _pid(value: str) -> str:
    try:
        number = int(value, 16 if value.startswith("0x") else 10)
        return str(number) if number > 4 else ""
    except ValueError:
        return ""


def normalize(record: dict, *, source_override: str = "", windows_values=None) -> Event:
    path = str(record.get("_source_path", "")).replace("\\", "/").casefold()
    if "raw_text" not in record and not path.endswith(".json"):
        path = _structured_path(path)
    source, path_host = _classify(path)
    if source_override:
        source = source_override
    raw = str(record.get("raw_text", ""))
    receiver = None
    if source == "json" and not raw:
        if "_COMM" in record and "MESSAGE" in record:
            receiver = journal_message(record)
        elif "timereported" in record:
            receiver = receiver_message(record)
    structured_ssh = None
    if receiver is not None:
        native_host, app, procid, message = receiver.host, receiver.app, receiver.pid, receiver.body
        if app in {"sshd", "sshd-session"}:
            structured_ssh = ssh_outcome(message, native_host, app, procid)
            if structured_ssh:
                source, raw = "syslog", message
        else:
            raw = message
            if access := VHOST_ACCESS.fullmatch(raw):
                client, identity_date, vhost, request = access.groups()
                raw = f"{vhost} {client} {identity_date} {request}"
            if HTTP_ACCESS.match(raw) or MISSING_REQUEST.fullmatch(raw):
                source = "web"
            else:
                raw = ""
    if source == "text" or (source == "json" and path.endswith((".jsonl", ".ndjson"))):
        if raw.lstrip().startswith("<Event"):
            source = "windows"
        elif "timestamp_ms" in record and "object" in record:
            source = "ecar"
        elif "ts" in record and ("uid" in record or "id.orig_h" in record):
            source = "zeek"
    structured_windows = None
    if source == "json" and not raw and ("winlog" in record or "SourceModuleType" in record):
        structured_windows = windows_record(record) if windows_values is None else windows_record(record, source_values=windows_values)
    if structured_windows is not None:
        source, fields = "windows", structured_windows[0]
        observed_clock = record.get("_derived_windows_time")
        if "systemtime" not in fields and isinstance(observed_clock, EventClock):
            fields["systemtime"] = observed_clock.utc
            fields["source_clock_basis"] = "same-host-bracketed-event-time"
    elif receiver is not None and source in {"syslog", "web"}:
        fields = {"hostname": native_host, "syslog_app": app, "syslog_hostname":native_host, "syslog_pid":procid}
    elif source == "windows":
        source, fields = _xml_fields(raw, source_values=windows_values)
    elif source in {"syslog", "text"} and "<Event" in raw[:256] and (wrapped := SYSMON_SYSLOG.match(raw)):
        sensor, parsed = _xml_fields(raw[wrapped.end():])
        if sensor == "linux-sysmon":
            source, fields = sensor, parsed
        else:
            fields = _fields(record, source)
    else:
        fields = _fields(record, source)

    def get(*keys: str) -> str:
        for key in keys:
            value = fields.get(key, "").strip()
            if value not in {"", "-", "(null)", "null", "none", "n/a"}:
                return value
        return ""

    timestamp = _timestamp(get("timestamp_ms"), milliseconds=True)
    if timestamp is None:
        if source == "linux-sysmon":
            timestamp = _timestamp(get("utctime"))
        if timestamp is None:
            timestamp = _timestamp(get("systemtime", "utctime", "ts", "timestamp", "@timestamp"))
    if source == "syslog" and (match := SYSLOG_TIMESTAMP.match(raw)):
        timestamp = _timestamp(match[1])
        if source_host := SYSLOG_5424_HOST.match(raw):
            if source_host[1] != "-":
                path_host = source_host[1].casefold()
    src_ip = get("sourceip", "src_ip", "id.orig_h", "ipaddress", "clientaddress")
    native_ssh = None
    if source == "syslog":
        # Only an anchored application envelope can supply these identity fields.
        for name in ("ssh_clock", "ssh_result", "ssh_account", "ssh_peer", "ssh_method", "syslog_received", "journal_machine"):
            fields.pop(name, None)
        if native_ssh := structured_ssh or ssh_identity(raw):
            fields.update(native_ssh)
            src_ip = native_ssh["ssh_peer"]
            if structured_ssh:
                timestamp = _timestamp(receiver.reported)
                if receiver.received:
                    fields["syslog_received"] = receiver.received
                if receiver.machine:
                    fields["journal_machine"] = receiver.machine
                    if timestamp is None:
                        fields["ssh_clock"] = "receiver"
            elif native_ssh["ssh_clock"] == "local":
                timestamp = None
    raw_uri = record.get("uri") if source == "zeek" and path.endswith("/http.json") else None
    if source == "web" and (match := HTTP_ACCESS.match(raw[:MAX_FIELD])):
        vhost, src_ip, date, method, uri, status, length, referer, agent = match.groups()
        raw_uri = uri
        fields.update(method=method.casefold(), uri=uri.casefold(), status=status,
                      status_code=status, response_bytes=length, client_ip=src_ip,
                      vhost=(vhost or "").casefold(), referrer=(referer or "")[:512].casefold(),
                      user_agent=(agent or "")[:256].casefold())
        try:
            timestamp = datetime.strptime(date, "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            pass
    elif (source == "web" and len(raw) <= MAX_FIELD and '"-"' in raw
          and (empty := MISSING_REQUEST.fullmatch(raw))):
        vhost, client, date, status, length = empty.groups()
        try:
            observed_at = datetime.strptime(date, "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            pass
        else:
            src_ip, timestamp = client, observed_at
            fields.update(vhost=(vhost or "").casefold(), client_ip=client, status=status,
                          status_code=status, response_bytes=length, request_line="absent")
    command = get("scriptblocktext", "commandline", "command_line", "processcommandline",
                  "command", "payload")
    if source == "bash":
        command = raw[:MAX_FIELD].casefold()
    image = get("image", "newprocessname", "sourceimage", "image_path", "imagepath",
                "process_path", "exe", "executable", "processname", "process_name")
    if not image and get("object") == "process":
        image = get("path", "name", "object_name")
    parent = get("parentimage", "parentprocessname", "parentimagepath", "parent_image",
                 "parent_image_path", "parent_path", "parent_process_name", "parentname")
    target = get("targetfilename", "targetobject", "targetimage", "target_image_path", "relative_target_name",
                 "relativetargetname", "file_path", "filename", "registry_key", "key")
    if not target and get("object") in {"file", "registry", "registry_key"}:
        target = get("path", "name", "object_name")
    user = get("targetusername", "user", "principal", "user_name", "username",
               "subjectusername", "account_name")
    if native_ssh:
        user = native_ssh["ssh_account"]
    if not user and source == "bash" and path:
        user = path.rsplit("/", 1)[-1].removesuffix(".bash_history")
    event_id = get("eventid", "event_id")
    pid = _pid(get("newprocessid", "sourceprocessid", "processid", "pid"))
    ppid = _pid(get("parentprocessid", "ppid", "creatorprocessid",
                    *(("processid",) if event_id == "4688" else ())))
    text = raw[:MAX_FIELD].casefold() if raw and source != "windows" else (
        " ".join(fields.values())[:MAX_FIELD]
    )
    if isinstance(raw_uri, str) and 0 < len(raw_uri) <= MAX_FIELD:
        fields["uri_raw"] = raw_uri
    object_type = get("object", "object_type")
    if source == "linux-sysmon":
        object_type = {"1": "process", "3": "flow", "5": "process", "11": "file",
                       "23": "file", "26": "file"}.get(event_id, "")
    return Event(
        source, path, text, _host(get("computer", "hostname", "host_name") or path_host),
        command, image, parent, user, event_id, get("action"), object_type,
        timestamp, src_ip, get("destinationip", "dst_ip", "dest_ip", "destination_ip", "id.resp_h"), pid, ppid,
        get("processguid", "sourceprocessguid", "process_guid"),
        get("parentprocessguid", "parent_guid"), target, fields,
    )

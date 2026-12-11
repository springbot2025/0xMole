"""Run release-pinned Zircolite Linux SQL on bounded, typed batches of offline evidence."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import OrderedDict, defaultdict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import regex

from .audit_context import AUDIT_LOG
from .event import MAX_FIELD
from .native_linux_audit import FIELD, _native_audit_header


def _identifier(name):
    return '"' + name.replace('"', '""') + '"'


@lru_cache(maxsize=2048)
def _regex(pattern):
    return regex.compile(pattern)


class _RuleDatabase(sqlite3.Connection):
    def match_regex(self, pattern, value):
        if value is None:
            return None
        value = str(value)
        if value in self.timed_out_values:
            return None
        try:
            return _regex(pattern).search(value, timeout=0.025) is not None
        except TimeoutError:
            self.timed_out_values.add(value)
            return None


def create_database(fields):
    """Create a private SQLite database. Input names are case-insensitive."""
    unique = {name.casefold(): name for name in fields}
    if "_physical_slot" in unique:
        raise ValueError("Reserved source field")
    db = sqlite3.connect(":memory:", factory=_RuleDatabase)
    db.timed_out_values = set()
    db.create_function("regexp", 2, db.match_regex)
    columns = [f"{_identifier(name)} TEXT COLLATE NOCASE" for name in unique.values()]
    db.execute("CREATE TABLE logs (" + ", ".join(["_physical_slot INTEGER PRIMARY KEY", *columns]) + ")")
    return db


def scan_batch(db, rules, records):
    """Yield (zero-based input offset, original rule). Missing fields are SQL NULL.

    The caller supplies only integrity-checked release SQL, already selected for
    the log source. Record values are exclusively ever sent as SQLite parameters.
    """
    if not records or not rules:
        return
    rows = [{k.casefold(): v for k, v in record.items() if v is not None} for record in records]
    available = set().union(*(row.keys() for row in rows))
    schema = [item[1].casefold() for item in db.execute("PRAGMA table_info(logs)")][1:]
    names = [name for name in schema if name in available]
    columns = ", ".join(map(_identifier, ["_physical_slot", *names]))
    params = ", ".join("?" for _ in range(len(names) + 1))
    db.execute("DELETE FROM logs")
    db.executemany(f"INSERT INTO logs ({columns}) VALUES ({params})",
                   ((i, *(record.get(name) for name in names)) for i, record in enumerate(rows)))
    for rule in rules:
        required = rule.get("required_fields", ())
        if required and not any(name.casefold() in available for name in required):
            continue
        matched = set()
        db.timed_out_values.clear()
        for sql in rule["rule"]:
            # Preserve the upstream WHERE clause and evaluate it in SQLite. Only
            # fetch the physical slot, even when a rule matches an entire batch.
            query = 'SELECT _physical_slot FROM (' + sql.rstrip(';') + ')'
            for (offset,) in db.execute(query):
                matched.add(offset)
        # A timed-out negative predicate can otherwise pass via NOT COALESCE.
        # Abstain from that rule on the affected record, leaving other records
        # and independent rules available to the caller.
        for offset in sorted(matched):
            if not db.timed_out_values or not any(str(v) in db.timed_out_values for v in rows[offset].values()):
                yield offset, rule


ASSETS = Path(__file__).with_name("open_rules_data")
MANIFEST_SHA = "136ec9b66389e23fc8d21b3e300b479364762ab9a33124758fca4b93e4c558c9"


def _verified(path, digest):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Zircolite asset failed its pinned SHA-256 check: {path.name}")
    return json.loads(raw)


PROCESS, FILE, NETWORK = "process_creation", "file_event", "network_connection"
BASE = {"Image", "User", "EventID", "CommandLine"}
SCHEMA = {
    PROCESS: BASE | {"ParentImage", "ParentCommandLine", "ParentProcessName", "CurrentDirectory",
                     "LogonId", "EffectiveUserId", "UserId"},
    FILE: BASE | {"TargetFilename", "FilePath", "file.path", "Action", "ParentImage"},
    NETWORK: BASE | {"DestinationHostname", "DestinationIp", "DestinationPort", "SourcePort",
                     "Protocol", "Initiated", "Action"},
    "auditd": {"type", "SYSCALL", "name", "nametype", "exe", "comm", "euid", "key", "unit",
               "AuditKey", "ExecveA1", "ExecveA2", "Image", "TargetFilename",
               *(f"a{i}" for i in range(8))},
    "kernel": {"Message"}, "syslog": {"Message", "process.name", "service.name"}, "sudo": {"USER"},
}
SCHEMA["linux"] = SCHEMA[PROCESS] | SCHEMA[FILE] | SCHEMA[NETWORK]


@lru_cache(maxsize=1)
def catalog():
    manifest = _verified(ASSETS / "manifest.json", MANIFEST_SHA)
    by_type, excluded = defaultdict(list), {}
    for filename, digest in manifest["artifacts"].items():
        if not filename.endswith("linux.json"):
            continue
        for rule in _verified(ASSETS / filename, digest):
            source = rule["logsource"]
            category = source.get("category") or source.get("service") or "linux"
            fields = {name.casefold() for name in SCHEMA.get(category, ())}
            missing = sorted(name for name in rule["required_fields"] if name.casefold() not in fields)
            if missing:
                excluded[rule["id"]] = {"source": rule["source"], "category": category, "fields": missing}
                continue
            if (rule.get("schema_version") != 2 or rule.get("result_type") != "event" or
                    rule.get("source_table") != "logs" or source["product"] != "linux"):
                raise ValueError("Unrecognized rule format in pinned Linux release")
            by_type[category].append(rule)
    return manifest, by_type, excluded


TACTICS = {
    "initial-access": "TA0001", "execution": "TA0002", "persistence": "TA0003",
    "privilege-escalation": "TA0004", "stealth": "TA0005", "defense-evasion": "TA0005",
    "credential-access": "TA0006", "discovery": "TA0007", "lateral-movement": "TA0008",
    "collection": "TA0009", "exfiltration": "TA0010", "command-and-control": "TA0011",
    "impact": "TA0040", "resource-development": "TA0042", "reconnaissance": "TA0043",
    "defense-impairment": "TA0112",
}
HOST = re.compile(r"[\w.-]{1,253}")
AUDIT = re.compile(r"^(?:node=([\w.-]{1,253})\s+)?type=(SYSCALL|PATH|EXECVE|SERVICE_STOP)\s+"
                   r"msg=audit\((\d{9,11})\.(\d{1,9}):(\d{1,16})\):\s+(.+)$")
SYSLOG = re.compile(r"^(?:<\d{1,3}>)?(?:\d{4}-\d\d-\d\dT\S+\s+)"
                    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]{8}\s+)?"
                    r"([\w.-]{1,253})\s+([\w.-]{1,64})(?:\[\d+\])?:\s+(.+)$")
SYSLOG5424 = re.compile(r"^<\d{1,3}>1\s+\d{4}-\d\d-\d\dT\S+\s+([\w.-]{1,253})"
                        r"\s+([\w.-]{1,64})\s+\S+\s+\S+\s+(?:-|(?:\[[^\]\r\n]*\])+)\s+(.+)$")
SUDO = re.compile(r"[\w.@-]+\s+:\s+TTY=[^;]+;\s*PWD=/[^;]*;\s*USER=(\S+)\s*;\s*COMMAND=/.+")
AUDIT_CALLS = {
    "c000003e": {"59": "execve", "322": "execveat", "41": "socket", "103": "syslog",
                 "135": "personality", "319": "memfd_create", "99": "sysinfo", "133": "mknod",
                 "259": "mknodat"},
    "40000003": {"11": "execve", "358": "execveat", "359": "socket", "103": "syslog",
                 "136": "personality", "356": "memfd_create", "116": "sysinfo", "14": "mknod",
                 "297": "mknodat"},
    "c00000b7": {"221": "execve", "281": "execveat", "198": "socket", "116": "syslog",
                 "92": "personality", "279": "memfd_create", "179": "sysinfo", "33": "mknodat"},
}
SYSMON_KIND = {"1": PROCESS, "3": NETWORK, "11": FILE}
ECAR_KIND = {("process", "create"): PROCESS, ("file", "create"): FILE, ("flow", "connect"): NETWORK,
             ("flow", "bind"): NETWORK}
ECAR = {"Image": "image_path", "ParentImage": "parent_image_path", "CommandLine": "command_line",
        "ParentCommandLine": "parent_command_line", "CurrentDirectory": "cwd", "LogonId": "session_id",
        "TargetFilename": "file_path", "DestinationIp": "dst_ip", "DestinationPort": "dst_port",
        "SourcePort": "src_port", "DestinationHostname": "destination_hostname", "Protocol": "protocol",
        "EffectiveUserId": "effective_user_id", "UserId": "user_id"}
KIND = {PROCESS: "process", FILE: "file", NETWORK: "flow"}


def _value(value):
    if type(value) not in (str, int):
        return None
    value = str(value)
    if not value or value in {"-", "(null)"} or len(value) >= MAX_FIELD or "\x00" in value:
        return None
    return value


@dataclass(slots=True)
class Evidence:
    ident: str
    category: str
    fields: dict
    host: str
    short: str
    timestamp: float
    source: str
    keys: tuple = ()
    parents: tuple = ()


def _endpoint(ident, e, record):
    if e.timestamp is None:
        return
    if e.source == "linux-sysmon":
        category = SYSMON_KIND.get(e.event_id)
        host = e.fields.get("computer", "")
        if not category or not HOST.fullmatch(host):
            return
        fields = {name: _value(e.fields.get(name.casefold())) for name in SCHEMA[category]}
        if category == FILE:
            fields["Action"] = "create"
    elif e.source == "ecar":
        category = ECAR_KIND.get((e.object_type, e.action))
        host = record.get("hostname")
        props = record.get("properties")
        if not (category and isinstance(host, str) and HOST.fullmatch(host) and isinstance(props, dict)):
            return
        # Preserve original case and argument spelling. In particular auditctl's
        # uppercase option and lower-case option are distinct actions.
        if any(str(props.get(name, "")).lower() not in {"", "success", "successful", "yes", "true"}
               for name in ("outcome", "result")):
            return
        if str(props.get("audit_exit", "0")).startswith("-"):
            return
        fields = {name: _value(props.get(key)) for name, key in ECAR.items() if name in SCHEMA[category]}
        fields["User"] = _value(record.get("principal"))
        if category in {FILE, NETWORK}:
            fields["Action"] = e.action
        if category == NETWORK:
            fields["Initiated"] = {"outbound": "true", "inbound": "false"}.get(props.get("direction"))
    else:
        return
    image = fields.get("Image") or ""
    if not image.startswith("/") or image.startswith("//") or "\\" in image:
        return
    if category == FILE:
        target = fields.get("TargetFilename") or ""
        if not target.startswith("/") or target.startswith("//"):
            return
        fields["FilePath"] = fields["file.path"] = target
    if category == PROCESS and fields.get("ParentImage"):
        fields["ParentProcessName"] = fields["ParentImage"].rsplit("/", 1)[-1]
    # Only process-lifetime GUIDs enter context expansion from this adapter.
    keys = (("guid", e.host, e.process_guid.strip("{}").lower()),) if e.process_guid.strip("{}0-") else ()
    parents = (("guid", e.host, e.parent_guid.strip("{}").lower()),) if e.parent_guid.strip("{}0-") else ()
    return Evidence(ident, category, fields, host.casefold(), e.host, e.timestamp, e.source, keys, parents)


def _audit_fields(kind, body):
    fields = {"type": kind}
    attrs = {}
    for match in FIELD.finditer(body):
        name, quoted, word = match.groups()
        if name in attrs:
            return None, {}
        value = quoted if quoted is not None else word
        attrs[name] = value
        if name not in SCHEMA["auditd"] or not _value(value):
            continue
        if kind in {"EXECVE", "PATH"} and quoted is None and name in {"name", *(f"a{i}" for i in range(8))}:
            if re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,2048}", value):
                try:
                    value = bytes.fromhex(value).decode("utf8")
                except UnicodeDecodeError:
                    continue
        fields[name] = _value(value)
    if kind == "SYSCALL":
        call = attrs.get("syscall", "")
        fields["SYSCALL"] = call if re.fullmatch("[a-z][a-z0-9_]+", call) else AUDIT_CALLS.get(
            attrs.get("arch"), {}).get(call)
    fields.update(AuditKey=fields.get("key"), Image=fields.get("exe"), TargetFilename=fields.get("name"))
    if kind == "EXECVE":
        fields.update(ExecveA1=fields.get("a1"), ExecveA2=fields.get("a2"))
    return fields, attrs


def _audit_header(e, record):
    if e.source not in {"syslog", "text"}:
        return
    raw = record.get("raw_text")
    if not isinstance(raw, str) or len(raw) > 16384 or "msg=audit(" not in raw[:220]:
        return
    header = _native_audit_header(e, record, AUDIT)
    if header:
        return header
    # The main audit parser accepts DNS hostnames. Local directory collectors
    # can also use a Unicode machine label. Use its exact directory and stream.
    parts = e.path.split("/")
    if len(parts) < 3 or parts[0] != "data" or not HOST.fullmatch(parts[1]) or not AUDIT_LOG.fullmatch(parts[-1]):
        return
    match = AUDIT.fullmatch(raw.partition("\x1d")[0])
    if match and not record.get("boot_id") and not parts[1].isascii():
        node, kind, sec, frac, serial, body = match.groups()
        return (parts[1], (node or parts[1]).casefold(), ("audit-log", e.path), "", sec,
                frac.ljust(9, "0"), serial), kind, body


def _syslog(ident, e, record):
    if e.source != "syslog" or e.timestamp is None:
        return
    raw = record.get("raw_text")
    frame = ((SYSLOG.fullmatch(raw) or SYSLOG5424.fullmatch(raw))
             if isinstance(raw, str) and len(raw) < MAX_FIELD else None)
    if not frame:
        return
    host, app, message = frame.groups()
    fields = {"Message": message, "process.name": app}
    result = [Evidence(ident, "syslog", fields, host.casefold(), e.host, e.timestamp, e.source)]
    if app == "kernel":
        result.append(Evidence(ident, "kernel", fields, host.casefold(), e.host, e.timestamp, e.source))
    if app == "sudo" and (sudo := SUDO.fullmatch(message)):
        result.append(Evidence(ident, "sudo", {"USER": sudo[1]}, host.casefold(), e.host, e.timestamp, e.source))
    return result


RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CAPABILITY_CHANGE = re.compile(
    r"(?:/(?:usr/)?sbin/)?setcap\s+(?:cap_[a-z_]+,)*(?:cap_setuid|cap_setgid)"
    r"(?:,cap_[a-z_]+)*[+=][eip]{1,3}\s+(?:\./|/tmp/|/var/tmp/|/dev/shm/)[\w./+-]+"
)


def _detail(item):
    f = item.fields
    if item.category == FILE:
        return f["Image"], f["TargetFilename"]
    if item.category == NETWORK:
        destination = f.get("DestinationHostname") or f.get("DestinationIp") or ""
        return f["Image"], f"{destination} {f.get('DestinationPort') or ''}".strip()
    if item.category == PROCESS:
        return f["Image"], f.get("CommandLine") or ""
    if item.category == "auditd":
        subject = f.get("exe") or f.get("a0") or f["type"]
        return subject, " ".join(str(f[k]) for k in ("name", "nametype", "unit", "SYSCALL", "comm",
                                                       "a0", "a1", "a2", "a3", "AuditKey") if f.get(k))
    return f.get("process.name") or item.category, f.get("Message") or f.get("USER") or ""


class OpenRulesCollector:
    """Offer release rule hits for investigation, preserving the input physical IDs."""

    def __init__(self):
        self.batches = defaultdict(list)
        self.dbs = {}
        self.audit = OrderedDict()
        self.hits = defaultdict(list)
        self.seen = defaultdict(set)

    def _enqueue(self, item):
        batch = self.batches[item.category]
        batch.append(item)
        if len(batch) == 256:
            self._flush(item.category)

    def _flush(self, category):
        batch = self.batches[category]
        if not batch:
            return
        _, catalog_by_type, _ = catalog()
        rules = catalog_by_type[category]
        if category in KIND:
            rules = rules + catalog_by_type["linux"]
        if category not in self.dbs:
            self.dbs[category] = create_database(SCHEMA["linux" if category in KIND else category])
        matched = defaultdict(list)
        for index, rule in scan_batch(self.dbs[category], rules, [e.fields for e in batch]):
            matched[index].append(rule)
        for index, rules in matched.items():
            item = batch[index]
            # Standalone informational and low rules include normal ps, curl,
            # file searches and administrative queries. Never promote them.
            explicit_privileged_change = (item.category == PROCESS and
                                          item.fields.get("Image") in {"/sbin/setcap", "/usr/sbin/setcap"} and
                                          CAPABILITY_CHANGE.fullmatch(item.fields.get("CommandLine") or ""))
            if not explicit_privileged_change and not any(RANK.get(r["level"], 0) >= 2 for r in rules):
                continue
            for rule in sorted(rules, key=lambda r: (-RANK.get(r["level"], 0), r["id"])):
                chosen = self.hits[rule["id"]]
                if len(chosen) >= 8 or sum(1 for old, _ in chosen if old.host == item.host) >= 3:
                    continue
                image, detail = _detail(item)
                signature = (item.host, item.category, image[:200], detail[:400])
                if signature not in self.seen[rule["id"]]:
                    self.seen[rule["id"]].add(signature)
                    chosen.append((item, rule))
        batch.clear()

    def _finish_audit(self, key, parts):
        if parts is None:
            return
        syscalls = [entry for entry in parts if entry[1] == "SYSCALL"]
        if len(syscalls) != 1:
            return
        syscall = syscalls[0][3]
        if syscall.get("success") != "yes" or not re.fullmatch(r"\d{1,18}", syscall.get("exit", "")):
            return
        stamp = float(key[-3] + "." + key[-2])
        for ident, kind, fields, attrs in parts:
            if kind == "PATH" and attrs.get("nametype") in {"PARENT", "UNKNOWN"}:
                continue
            self._enqueue(Evidence(ident, "auditd", fields, key[1], key[1].partition(".")[0],
                                   stamp, "auditd"))

    def feed(self, ident, event, record):
        if event.source in {"linux-sysmon", "ecar"}:
            item = _endpoint(ident, event, record)
            if item:
                self._enqueue(item)
            return
        if event.source not in {"text", "syslog"}:
            return
        header = _audit_header(event, record)
        if not header:
            for item in _syslog(ident, event, record) or ():
                self._enqueue(item)
            return
        key, kind, body = header
        fields, attrs = _audit_fields(kind, body)
        if kind == "SERVICE_STOP":
            # Auditd commonly quotes the entire service result in msg='...'.
            units = re.findall(r"(?:^|\s|msg=')unit=([\w@.:-]+)(?=\s|$)", body)
            results = re.findall(r"(?:^|\s|msg=')res=([\w-]+)(?='|\s|$)", body)
            if fields and results == ["success"] and len(units) == 1:
                fields["unit"] = units[0]
                stamp = float(key[-3] + "." + key[-2])
                self._enqueue(Evidence(ident, "auditd", fields, key[1], key[1].partition(".")[0],
                                       stamp, "auditd"))
            return
        if key not in self.audit and len(self.audit) == 192:
            self._finish_audit(*self.audit.popitem(last=False))
        parts = self.audit.setdefault(key, [])
        if parts is not None:
            if fields is None or len(parts) >= 32:
                self.audit[key] = None
            else:
                parts.append((ident, kind, fields, attrs))

    def apply(self, rows):
        from .detection import Observation

        for key, parts in self.audit.items():
            self._finish_audit(key, parts)
        self.audit.clear()
        try:
            for category in list(self.batches):
                self._flush(category)
        finally:
            for db in self.dbs.values():
                db.close()
            self.dbs.clear()
        if not self.hits:
            return
        manifest, _, _ = catalog()
        index = {row.ident: row for row in rows}
        by_ident = defaultdict(list)
        # Give distinct rules a first representative before taking additional
        # observations from frequently matched rules.
        groups = sorted(self.hits.values(), key=lambda g: (-RANK.get(g[0][1]["level"], 0), g[0][1]["id"]))
        for i in range(8):
            for group in groups:
                if i < len(group):
                    item, rule = group[i]
                    if item.ident in by_ident or len(by_ident) < 256:
                        by_ident[item.ident].append((item, rule))
        for ident, matches in by_ident.items():
            matches.sort(key=lambda m: (-RANK.get(m[1]["level"], 0), m[1]["id"]))
            item, first = matches[0]
            image, detail = _detail(item)
            row = index.get(ident)
            if row is None:
                row = Observation(ident, item.timestamp, item.source, item.short, KIND.get(item.category, item.category),
                                  (image[:200], detail[:1200]), (), item.parents, [], review_only=True,
                                  review_keys=item.keys, host_identity=item.host)
                index[ident] = row
                rows.append(row)
            if not (row.review_role or row.review_group or row.signals or row.corroborated_signals or row.review_signals):
                row.review_role = "open-rule-match"
                row.review_group = ("open-rules", item.host, first["id"], ident)
            scope = manifest["sources"][first["source"]]
            url = f"https://github.com/{scope['repository']}/blob/{scope['revision']}/{first['filename']}"
            note = (f"Offline Zircolite SQL matched this {item.category} observation. "
                    f"{first['title']}. {first['id']} by {first['author']}. "
                    "A rule title does not verify its named exploit, intent or outcome. "
                    "Review the recorded operation, target and independent evidence. "
                    f"{first['license']}. {url}")
            row.review_note = " ".join(filter(None, (row.review_note, note)))
            for _, rule in matches:
                source = "SigmaHQ" if rule["source"] == "sigmahq" else rule["source"]
                tactics = {TACTICS[tag[7:].replace("_", "-")] for tag in rule["tags"]
                           if tag.startswith("attack.") and tag[7:].replace("_", "-") in TACTICS}
                tactic = next(iter(tactics)) if len(tactics) == 1 else ""
                reason = f"Zircolite/{source} {rule['id']} {rule['title']} ({rule['author']})"
                row.review_signals.append((tactic, 61 + 2 * RANK.get(rule["level"], 0), reason))

"""Read account events from LAUREL's native JSON Lines audit export."""
import json
import re

from .linux_account_audit import TOOLS
from .native_linux_audit import BOOT, CALLS, HOST


EVENT_ID = re.compile(r"([0-9]{9,11})\.([0-9]{3}):([0-9]{1,16})")
EXPORT = re.compile(r"(?:laurel|audit)(?:\.log)?\.(?:json|jsonl|ndjson)(?:\.[0-9]+)?")
AUDIT_LOG = re.compile(r"audit\.log(?:\.[0-9]+)?")
RECORD_TYPES = frozenset({"SYSCALL", "ADD_USER", "DEL_USER", "USER_MGMT"})


def _argv(record):
    args = record.get("ARGV") if isinstance(record, dict) else None
    if (not isinstance(args, list) or not 2 <= len(args) <= 48 or
            not all(isinstance(v, str) and 0 < len(v) <= 256 and v.isprintable() for v in args)):
        return ()
    return tuple(args)


def _scalars(record, names):
    # Preserve lowercase kernel values. Translated/enriched uppercase fields
    # can name the same account differently on the offline processing host.
    return {key: str(record[key]) for key in names if type(record.get(key)) in (int, str)}


def laurel_account_fact(ident, record):
    from .linux_account_links import Fact, _account_effect, _operator, _process_ids, _recorded_login

    path = record.get("_source_path")
    if not isinstance(path, str):
        return
    parts = path.replace("\\", "/").split("/")
    if (len(parts) < 3 or parts[0] != "data" or not HOST.fullmatch(parts[1].lower()) or
            any(v in {"", ".", ".."} for v in parts) or
            not (EXPORT.fullmatch(parts[-1].lower()) or AUDIT_LOG.fullmatch(parts[-1].lower()))):
        return
    boot = record.get("boot_id", "")
    if not isinstance(boot, str):
        return
    boot = boot.lower().replace("-", "")
    if boot and not BOOT.fullmatch(boot):
        return
    if "raw_text" in record:
        raw = record["raw_text"]
        if not isinstance(raw, str) or len(raw) > 65536 or not raw.lstrip().startswith("{"):
            return
        try:
            record = json.loads(raw)
        except (ValueError, RecursionError):
            return
    if not isinstance(record, dict) or not isinstance(record.get("ID"), str) or not (stamp := EVENT_ID.fullmatch(record["ID"])):
        return
    collector = parts[1].lower()
    node = record.get("NODE", collector)
    if not isinstance(node, str) or not HOST.fullmatch(node.lower()):
        return
    kinds = RECORD_TYPES.intersection(record)
    if len(kinds) != 1:
        return
    kind, = kinds
    body = record[kind]
    if not isinstance(body, dict):
        return
    sec, millis, serial = stamp.groups()
    scope = collector, node.lower(), boot
    key = (collector, scope[1], ("laurel-json", "/".join(parts[:-1])), boot, sec, millis.ljust(9, "0"), serial)
    args = dict(ident=ident, clock=int(sec) + int(millis) / 1000, key=key)
    fields = _scalars(body, ("pid", "ppid", "auid", "ses", "uid", "euid", "exe", "tty", "arch", "syscall", "success", "exit"))
    if kind != "SYSCALL":
        message = body.get("msg")
        if not isinstance(message, dict):
            return
        result = _scalars(message, ("op", "id", "acct", "exe", "terminal", "res"))
        return _account_effect(scope, args, kind, fields, result.get("op", ""), result)

    arch = fields.get("arch", "").removeprefix("0x")
    if (CALLS.get(arch, {}).get(fields.get("syscall")) != "exec" or fields.get("success") != "yes" or
            fields.get("exit") != "0" or fields.get("euid") != "0" or fields.get("exe") not in TOOLS["useradd"] or
            not _process_ids(fields.get("pid", ""), fields.get("ppid", ""))):
        return
    operands = _argv(record.get("EXECVE"))
    if (not operands or type(record["EXECVE"].get("argc")) is not int or record["EXECVE"]["argc"] != len(operands) or
            "PROCTITLE" in record and _argv(record["PROCTITLE"]) != operands):
        operands = ()
    auid, session, tty = (fields.get(k, "") for k in ("auid", "ses", "tty"))
    return scope, Fact(kind=kind, pid=fields["pid"], actor=_operator(auid, session, tty), detail=fields["exe"],
                       login=_recorded_login(auid, session, tty), argv=operands, **args)

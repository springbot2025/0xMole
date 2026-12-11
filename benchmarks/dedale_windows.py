"""Recover native EventData carried in DEDALE's ECS fields."""

from __future__ import annotations

import re


_SYSMON = "microsoft-windows-sysmon"
_SYSMON_CODES = {"1", "5", "7", "10", "11", "17", "18", "22"}
_UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", re.IGNORECASE | re.ASCII)
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?")
_MESSAGE_FIELDS = {
    "1": {"UtcTime"}, "5": {"UtcTime"}, "7": {"UtcTime"}, "10": {"UtcTime"},
    "11": {"UtcTime"}, "17": {"UtcTime", "PipeName"}, "18": {"UtcTime", "PipeName"},
    "22": {"UtcTime", "QueryName", "QueryStatus", "QueryResults"},
}


def _uuid(value: object) -> str:
    if not isinstance(value, str):
        return ""
    identifier = value[1:-1] if value.startswith("{") and value.endswith("}") else value
    if _UUID.fullmatch(identifier) and identifier.strip("0-"):
        return value
    return ""


def _id(value: object) -> int | None:
    if (isinstance(value, str) and 1 <= len(value) <= 10
            and value.isascii() and value.isdecimal()):
        value = int(value)
    return value if type(value) is int and 0 < value < 2**32 else None


def _hashes(record: dict) -> str:
    stored = record.get("hash", {})
    entries = []
    for name, size in (("md5", 32), ("sha1", 40), ("sha256", 64), ("imphash", 32)):
        digest = record.get("pe", {}).get("imphash") if name == "imphash" else stored.get(name)
        if isinstance(digest, str) and len(digest) == size and re.fullmatch(r"[a-fA-F0-9]+", digest):
            entries.append(f"{name.upper()}={digest}")
    return ",".join(entries)


def _message_fields(message: str, code: str) -> dict[str, str]:
    """Use only unambiguous labeled Sysmon metadata omitted by the ECS mapping."""
    found = {}
    repeated = set()
    accepted = _MESSAGE_FIELDS[code]
    for line in message.splitlines():
        name, _, value = line.partition(":")
        name = name.strip()
        if name not in accepted:
            continue
        if name in found:
            repeated.add(name)
        found[name] = value.strip()
    return {name: value for name, value in found.items()
            if name not in repeated and 0 < len(value) <= 4096
            and (name != "UtcTime" or _UTC.fullmatch(value))}


def native_windows_fields(record: dict) -> dict[str, str | int]:
    """Return supplemental fields while leaving publisher EventData authoritative."""
    winlog = record.get("winlog", {})
    channel = str(winlog.get("channel", "")).casefold()
    provider = str(winlog.get("provider_name", "")).casefold()
    code = str(record.get("event", {}).get("code", ""))
    actual = {key.casefold() for key, value in winlog.get("event_data", {}).items()
              if value is not None and value != ""}

    execution = winlog.get("process", {})
    fields = {
        "ExecutionProcessID": _id(execution.get("pid")),
        "ExecutionThreadID": _id(execution.get("thread", {}).get("id")),
    }
    if code in _SYSMON_CODES and (provider == _SYSMON or channel == f"{_SYSMON}/operational"):
        process = record.get("process", {})
        image = process.get("executable")
        guid = _uuid(process.get("entity_id"))
        pid = _id(process.get("pid"))
        if code == "10":
            fields.update(SourceImage=image, SourceProcessGUID=guid, SourceProcessId=pid,
                          SourceThreadId=_id(process.get("thread", {}).get("id")))
        else:
            fields.update(Image=image, ProcessGuid=guid, ProcessId=pid)

        file = record.get("file", {})
        if code == "1":
            parent = process.get("parent", {})
            fields.update(CommandLine=process.get("command_line"),
                          CurrentDirectory=process.get("working_directory"),
                          ParentImage=parent.get("executable"),
                          ParentProcessGuid=_uuid(parent.get("entity_id")),
                          ParentProcessId=_id(parent.get("pid")),
                          ParentCommandLine=parent.get("command_line"), Hashes=_hashes(process))
            user = record.get("user", {})
            if isinstance(user.get("name"), str):
                domain = user.get("domain")
                fields["User"] = f"{domain}\\{user['name']}" if domain else user["name"]
        elif code == "7":
            fields.update(ImageLoaded=file.get("path"), Hashes=_hashes(file))
        elif code == "11":
            fields["TargetFilename"] = file.get("path")
        elif code == "22":
            fields["QueryName"] = record.get("dns", {}).get("question", {}).get("name")

        message = record.get("message")
        if isinstance(message, str):
            for name, value in _message_fields(message, code).items():
                if not fields.get(name):
                    fields[name] = value
    elif "powershell" in (provider + " " + channel):
        powershell = record.get("powershell", {})
        fields["ActivityID"] = _uuid(winlog.get("activity_id"))
        if code == "4104":
            script = powershell.get("file", {})
            fields.update(ScriptBlockText=script.get("script_block_text"),
                          ScriptBlockId=_uuid(script.get("script_block_id")),
                          MessageNumber=_id(powershell.get("sequence")),
                          MessageTotal=_id(powershell.get("total")))
        elif code in {"4103", "800"}:
            fields.update(Path=record.get("file", {}).get("path"),
                          HostApplication=record.get("process", {}).get("command_line"))

    return {key: value for key, value in fields.items()
            if key.casefold() not in actual and type(value) in {str, int} and value != ""}

"""Recognize recorded Linux Sysmon process requests without assuming file access."""

import re
import shlex

from .event import Event


_READER = re.compile(r"/(?:usr/)?bin/(cat|tac|head|tail|more|less)")
_HISTORY = re.compile(r"/(?:root|home/(?P<owner>[a-zA-Z0-9_.-]{1,80}))/"
                      r"(?:\.(?:bash|zsh|sh)_history|\.local/share/fish/fish_history)")


def history_request(event: Event) -> str:
    if (event.source != "linux-sysmon" or event.event_id != "1" or event.timestamp is None or
            not event.user or not event.fields.get("computer")):
        return ""
    reader = _READER.fullmatch(event.image)
    if not reader or "history" not in event.command or len(event.command) > 2048:
        return ""
    try:
        argv = shlex.split(event.command)
    except ValueError:
        return ""
    if not argv or argv[0] not in {reader[1], event.image}:
        return ""
    args = argv[1:]
    if reader[1] in {"head", "tail"} and args[:1] == ["-n"] and len(args) >= 2 and args[1].isdecimal():
        args = args[2:]
    if args[:1] == ["--"]:
        args = args[1:]
    if len(args) != 1:
        return ""
    operand = args[0]
    if not operand.startswith("/"):
        cwd = event.fields.get("currentdirectory", "")
        if not cwd.startswith("/") or ".." in cwd.split("/") or ".." in operand.split("/"):
            return ""
        operand = cwd.rstrip("/") + "/" + operand.removeprefix("./")
    if not (target := _HISTORY.fullmatch(operand)):
        return ""
    owner = target["owner"] or "root"
    if owner in {".", ".."} or event.user == owner or owner == "root" and event.user == "0":
        return ""
    return operand

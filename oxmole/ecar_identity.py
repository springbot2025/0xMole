"""Resolve eCAR evidence to the process instance recorded by the sensor."""

from __future__ import annotations

from collections import defaultdict
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
PROCESS_EFFECTS = {"file", "module", "flow", "registry", "thread"}


def _uuid(value: str) -> str:
    return value if UUID.fullmatch(value) and value.strip("0-") else ""


def entities(event: Event) -> tuple[str, str]:
    if event.source != "ecar" or not event.host or event.timestamp is None:
        return "", ""
    obj = event.object_type
    if obj == "process" and event.action in {"create", "terminate"}:
        subject = _uuid(event.fields.get("objectid", ""))
        parent = _uuid(event.fields.get("actorid", "")) if event.action == "create" else ""
        return subject, parent
    if obj in PROCESS_EFFECTS or (obj == "process" and event.action == "open"):
        return _uuid(event.fields.get("actorid", "")), ""
    return "", ""


def _pid(keys) -> str:
    return next((key[-1] for key in keys if key[0] == "pid"), "")


class EcarProcessIndex:
    """Each effect can name one owner. A reused or ambiguous UUID has no owner."""

    def __init__(self, rows: list[Observation], limit: int):
        launches = {}
        ends = {}
        for index, row in enumerate(rows):
            if not row.native_actor or row.timestamp is None:
                continue
            key = (row.host_identity, row.native_actor)
            if row.operation == "create" and row.kind == "process":
                launches[key] = index if key not in launches else None
            elif row.kind == "process_end":
                ends[key] = min(row.timestamp, ends.get(key, row.timestamp))
        self.owner = {}
        children = defaultdict(list)
        for index, row in enumerate(rows):
            is_launch = row.kind == "process" and row.operation == "create"
            actor = row.native_parent if is_launch else row.native_actor
            if not actor or row.timestamp is None:
                continue
            key = (row.host_identity, actor)
            parent = launches.get(key)
            if parent is None or index == parent:
                continue
            start = rows[parent]
            if not start.timestamp <= row.timestamp <= ends.get(key, float("inf")):
                continue
            actor_pid = _pid(row.parents if is_launch else row.keys)
            start_pid = _pid(start.keys)
            if actor_pid and start_pid and actor_pid != start_pid:
                continue
            relation = "parent-child" if is_launch else "process-effect"
            self.owner[index] = (parent, relation)
            children[parent].append(index)
        self.children = {}
        for parent, related in children.items():
            # Show different kinds of effects before repeated module or file events.
            first = {}
            ordered = sorted(related, key=lambda i: (-rows[i].score, rows[i].timestamp, rows[i].ident))
            for i in ordered:
                first.setdefault((rows[i].kind, rows[i].operation), i)
            self.children[parent] = list(dict.fromkeys([*first.values(), *ordered]))[:limit]

    def neighbors(self, index: int) -> dict[int, str]:
        result = {i: self.owner[i][1] for i in self.children.get(index, ())}
        if index in self.owner:
            parent, relation = self.owner[index]
            result[parent] = relation
        return result

    def permits_pid(self, a: int, b: int, relation: str, rows: list[Observation]) -> bool:
        left, right = rows[a], rows[b]
        if left.source != "ecar" or right.source != "ecar":
            return True
        if relation == "lineage":
            known = [(child, parent) for child, parent in ((a, b), (b, a))
                     if rows[child].kind == rows[parent].kind == "process"
                     and rows[child].operation == rows[parent].operation == "create"
                     and rows[child].native_parent and rows[parent].native_actor]
            return not known or any(self.owner.get(child) == (parent, "parent-child")
                                    for child, parent in known)
        if relation != "pid" or not left.native_actor or not right.native_actor:
            return True
        if left.native_actor != right.native_actor:
            return False
        for start, effect in ((a, b), (b, a)):
            if rows[start].kind == "process" and rows[start].operation == "create":
                return self.owner.get(effect) == (start, "process-effect")
        return True

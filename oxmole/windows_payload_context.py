"""Trace execution of user-space code staged by a corroborated Windows process."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


_CODE = re.compile(
    r"[a-z]:\\(?:users\\(?:public|[^\\]+\\(?:downloads|desktop|appdata\\(?:roaming|local)))"
    r"|windows\\temp|temp)\\[^<>\r\n\"|:*?]+\.(?:exe|dll|pyd|ocx)"
)
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_HASH = re.compile(r"(?:^|,)\s*sha256=([0-9a-f]{64})(?=,|$)")


def _guid(value: str) -> str:
    value = value.removeprefix("{").removesuffix("}")
    return value if _UUID.fullmatch(value) and value.strip("0-") else ""


def _code(value: str) -> str:
    path = value.replace("/", "\\")
    if _CODE.fullmatch(path) and all(part not in {"", ".", ".."} for part in path.split("\\")):
        return path
    return ""


@dataclass(frozen=True, slots=True)
class PayloadFact:
    role: str
    host: str
    guid: str
    pid: str
    image: str
    target: str = ""
    peer_guid: str = ""
    peer_pid: str = ""
    digest: str = ""
    unsigned: bool = False


def windows_payload_fact(event: Event) -> PayloadFact | None:
    if event.source != "windows" or event.event_id not in {"1", "5", "7", "10", "11", "23", "26"}:
        return None
    fields = event.fields
    if (event.timestamp is None or
            fields.get("provider", "microsoft-windows-sysmon") != "microsoft-windows-sysmon" or
            not (fields.get("provider") or fields.get("channel") == "microsoft-windows-sysmon/operational")):
        return None
    host = fields.get("computer", "").strip().rstrip(".")
    if not host:
        return None
    code = event.event_id
    if code in {"11", "23", "26"}:
        target = _code(event.target)
        if target:
            # Include other writers and deletions. An ambiguous version cannot be attributed.
            return PayloadFact("write" if code == "11" else "delete", host, _guid(event.process_guid),
                               event.pid, event.image, target)
        return None
    image = _code(event.image)
    guid = _guid(event.process_guid)
    if not guid or not event.pid or not image.endswith(".exe"):
        return None
    identity = host, guid, event.pid, image
    if code == "5":
        return PayloadFact("exit", *identity)
    if code == "10":
        target_guid = _guid(fields.get("targetprocessguid", ""))
        target = _code(event.target)
        if target_guid and target.endswith(".exe"):
            return PayloadFact("access", *identity, target, target_guid, fields.get("targetprocessid", ""))
        return None
    hashes = _HASH.findall(fields.get("hashes", ""))
    digest = hashes[0] if len(hashes) == 1 else ""
    if code == "1":
        return PayloadFact("launch", *identity, event.parent, event.parent_guid,
                           event.ppid, digest)
    target = _code(fields.get("imageloaded", ""))
    if target:
        return PayloadFact("load", *identity, target, digest=digest,
                           unsigned=fields.get("signed") == "false")
    return None


def _time(item):
    return item[0].timestamp


def _unique(entries, start, end):
    left = bisect_left(entries, start, key=_time)
    right = bisect_right(entries, end, key=_time)
    return entries[left] if right == left + 1 else None


def refine_windows_payloads(records: list[tuple[Observation, PayloadFact]]) -> None:
    # A root requires an independent, high-confidence verdict on the launch itself.
    # This check also avoids indexing the ordinary case with no eligible roots.
    roots = {(fact.host, fact.guid) for row, fact in records if fact.role == "launch"
             and any(tactic and score >= 85 for tactic, score, _ in row.corroborated_signals + row.signals)}
    if not roots:
        return
    by_role = defaultdict(list)
    by_pid = defaultdict(list)
    versions = defaultdict(list)
    contacts = defaultdict(list)
    for row, fact in records:
        actor = fact.host, fact.guid
        if fact.role in {"write", "delete"}:
            versions[fact.host, fact.target].append((row, fact))
        elif fact.role == "access":
            contacts[fact.host, fact.guid, fact.peer_guid].append((row, fact))
        else:
            by_role[fact.role, actor].append((row, fact))
            if fact.role == "launch":
                by_pid[fact.host, fact.peer_pid].append((row, fact))
    for group in (*versions.values(), *contacts.values()):
        group.sort(key=_time)

    def signature(row, fact):
        actor = fact.host, fact.guid
        if len(by_role["launch", actor]) != 1 or not fact.digest:
            return None
        own = [(item, load) for item, load in by_role["load", actor] if load.target == fact.image]
        if len(own) == 1:
            item, load = own[0]
            if (load.unsigned and load.digest == fact.digest and load.pid == fact.pid
                    and load.image == fact.image and row.timestamp <= item.timestamp <= row.timestamp + 20):
                return item
        return None

    def alive(actor, stamp):
        return not any(item.timestamp < stamp for item, _ in by_role["exit", actor])

    frontier = []
    for actor in roots:
        if len(by_role["launch", actor]) == 1:
            row, fact = by_role["launch", actor][0]
            if signature(row, fact):
                frontier.append((row, fact))
    accepted = {(fact.host, fact.guid) for _, fact in frontier}
    parents = {}
    confirmed = {}

    def mark(row, score, reason):
        if row.ident not in confirmed or confirmed[row.ident][1] < score:
            confirmed[row.ident] = (row, score, reason)

    for _ in range(2):
        children = []
        for origin, parent in frontier:
            owner = parent.host, parent.guid
            for row, proc in by_pid.get((parent.host, parent.pid), ()):
                actor = proc.host, proc.guid
                if (actor in accepted or not origin.timestamp < row.timestamp <= origin.timestamp + 300
                        or (proc.target and proc.target != parent.image)
                        or (proc.peer_guid and _guid(proc.peer_guid) != parent.guid)
                        or not alive(owner, row.timestamp)):
                    continue
                own_image = signature(row, proc)
                if own_image is None or not alive(actor, own_image.timestamp):
                    continue
                # With a missing parent GUID, require an independent process-access record
                # naming both executable paths, PIDs and GUIDs at the launch time.
                access = _unique(contacts.get((proc.host, parent.guid, proc.guid), ()),
                                 row.timestamp - 2, row.timestamp + 2)
                if access and (access[1].image, access[1].pid, access[1].target, access[1].peer_pid) != (
                        parent.image, parent.pid, proc.image, proc.pid):
                    access = None
                if not proc.peer_guid and access is None:
                    continue
                writes = versions.get((proc.host, proc.image), ())
                if proc.image == parent.image and proc.digest == parent.digest:
                    # A verified relaunch must use the same observed on-disk version.
                    if bisect_right(writes, own_image.timestamp, key=_time) != bisect_right(
                            writes, origin.timestamp, key=_time):
                        continue
                else:
                    stage = _unique(writes, origin.timestamp, own_image.timestamp)
                    if (not stage or stage[1].role != "write" or stage[0].timestamp >= row.timestamp or
                            (stage[1].guid, stage[1].pid, stage[1].image) !=
                            (parent.guid, parent.pid, parent.image)):
                        continue
                    mark(stage[0], 79, "confirmed-process-stages-executed-child-image")
                accepted.add(actor)
                parents[actor] = owner
                children.append((row, proc))
                mark(row, 87, "verified-unsigned-payload-launch")
                mark(own_image, 78, "verified-unsigned-payload-self-image")
                if access:
                    mark(access[0], 77, "observed-parent-access-at-payload-launch")
        frontier = children

    for actor, owner in parents.items():
        launch, proc = by_role["launch", actor][0]
        for row, module in by_role["load", actor]:
            if (module.target == proc.image or not module.unsigned or not module.digest or
                    (module.pid, module.image) != (proc.pid, proc.image) or
                    not launch.timestamp <= row.timestamp <= launch.timestamp + 300 or not alive(actor, row.timestamp)):
                continue
            stage = _unique(versions.get((proc.host, module.target), ()), row.timestamp - 300, row.timestamp)
            if not stage or stage[1].role != "write" or stage[0].timestamp >= row.timestamp:
                continue
            writer = stage[1].host, stage[1].guid
            if writer not in (actor, owner):
                continue
            creation, identity = by_role["launch", writer][0]
            if ((stage[1].pid, stage[1].image) != (identity.pid, identity.image)
                    or creation.timestamp > stage[0].timestamp or not alive(writer, stage[0].timestamp)):
                continue
            mark(stage[0], 75, "payload-created-observed-code-module")
            mark(row, 76, "payload-loaded-observed-unsigned-code-module")
    for row, confidence, reason in confirmed.values():
        row.corroborated_signals.append(("TA0002", confidence, reason))

"""Trace short, typed provenance paths through records from one scene."""

from __future__ import annotations

from collections import deque
from time import monotonic

from .detection import Observation, Timeline, _rooted_path
from .ecar_identity import EcarProcessIndex
from . import ecar_operations
from . import zeek_protocol_review


MAX_DEPTH = 3
MAX_VISITED = 32
MAX_EDGES_PER_RECORD = 12
PROCESS_EFFECTS = {"file", "flow", "registry", "12", "13", "14", "process_end"}
FILE_WRITES = {"create", "file-create", "write", "modify", "rename", "file-rename"}
NETWORK_RECORDS = {"conn", "ssl", "http", "files"}
EDGE_PRIORITY = {
    "parent-child": 5, "write-execute": 5, "socket-connection": 4,
    "connection-protocol": 4, "process-effect": 3,
    ecar_operations.PERFORMER: 2, ecar_operations.FILE_READ: 4,
    zeek_protocol_review.MAIL_FILE: 4, zeek_protocol_review.PE_FILE: 5, zeek_protocol_review.RPC_FLOW: 4,
}


def _elapsed(first: Observation, second: Observation) -> float:
    if first.timestamp is None or second.timestamp is None:
        return float("inf")
    return second.timestamp - first.timestamp


class EvidencePaths:
    def __init__(self, rows: list[Observation], timeline: Timeline) -> None:
        self.rows = rows
        self.timeline = timeline
        self.cache: dict[int, dict[int, str]] = {}
        self.ecar = EcarProcessIndex(rows, MAX_EDGES_PER_RECORD)
        self.operation_links = ecar_operations.observations(rows)
        self.protocol_links = zeek_protocol_review.relations(rows)

    def same_host(self, first: Observation, second: Observation) -> bool:
        if not first.host or first.host != second.host:
            return False
        left = first.host_identity or first.host
        right = second.host_identity or second.host
        if left == right:
            return left != first.host or first.host not in self.timeline.ambiguous
        return first.host in {left, right} and first.host not in self.timeline.ambiguous

    def neighbors(self, index: int) -> dict[int, str]:
        if index not in self.cache:
            self.cache[index] = self._edges(index)
        return self.cache[index]

    def _edges(self, index: int) -> dict[int, str]:
        row = self.rows[index]
        if row.timestamp is None:
            return {}
        edges = self.ecar.neighbors(index)
        edges.update(self.operation_links.get(index, ()))
        edges.update(self.protocol_links.get(index, ()))

        def add(other: int, relation: str) -> None:
            if other != index and (
                    other not in edges or EDGE_PRIORITY[relation] > EDGE_PRIORITY[edges[other]]):
                edges[other] = relation

        for key in row.keys:
            if key[0] == "guid" and row.kind == "process":
                for other in self.timeline.near(row, key, child=True):
                    child = self.rows[other]
                    if (child.kind == "process" and self.same_host(row, child)
                            and 0 <= _elapsed(row, child) <= 300):
                        add(other, "parent-child")
            if key[0] not in {"guid", "artifact", "flow", "zeek"}:
                continue
            for other in self.timeline.near(row, key):
                peer = self.rows[other]
                if relation := self._relation(row, peer, key):
                    add(other, relation)
        if row.kind == "process":
            for key in row.parents:
                if key[0] != "guid":
                    continue
                for other in self.timeline.near(row, key):
                    parent = self.rows[other]
                    if (parent.kind == "process" and self.same_host(parent, row)
                            and 0 <= _elapsed(parent, row) <= 300):
                        add(other, "parent-child")
        owner = self.ecar.owner.get(index)
        ordered = sorted(edges, key=lambda other: (
            not (owner and owner[0] == other),
            -EDGE_PRIORITY[edges[other]], -self.rows[other].score,
            abs(_elapsed(row, self.rows[other])), self.rows[other].ident,
        ))
        return {other: edges[other] for other in ordered[:MAX_EDGES_PER_RECORD]}

    def _relation(self, row: Observation, peer: Observation, key: tuple[str, ...]) -> str:
        name = key[0]
        kinds = {row.kind, peer.kind}
        if name in {"guid", "artifact"} and not self.same_host(row, peer):
            return ""
        if name == "guid" and "process" in kinds and kinds & PROCESS_EFFECTS:
            process, effect = (row, peer) if row.kind == "process" else (peer, row)
            if 0 <= _elapsed(process, effect) <= 150:
                return "process-effect"
        if name == "artifact" and kinds == {"file", "process"}:
            written, process = (row, peer) if row.kind == "file" else (peer, row)
            if (written.operation in FILE_WRITES and
                    _rooted_path(written.activity[1]) == _rooted_path(process.activity[0]) == key[-1]
                    and 0 <= _elapsed(written, process) <= 420):
                return "write-execute"
        if (name == "flow" and "flow" in kinds and kinds & NETWORK_RECORDS
                and row.source != peer.source and abs(_elapsed(row, peer)) <= 45):
            return "socket-connection"
        if (name == "zeek" and "conn" in kinds and len(kinds) == 2 and kinds <= NETWORK_RECORDS
                and abs(_elapsed(row, peer)) <= 120):
            return "connection-protocol"
        return ""

    def trace(self, index: int, known: set[int], limit: int, deadline: float) -> list[int]:
        """Return new endpoints together with previously unseen path members."""
        parent = {index: index}
        pending = deque([(index, 0)])
        while pending and len(parent) < MAX_VISITED and monotonic() < deadline:
            current, depth = pending.popleft()
            if depth == MAX_DEPTH:
                continue
            for other in self.neighbors(current):
                if other not in parent:
                    parent[other] = current
                    pending.append((other, depth + 1))
                if len(parent) == MAX_VISITED:
                    break
        if monotonic() >= deadline:
            return []

        result: dict[int, None] = {}
        visible_kinds = {self.rows[i].kind for i in known}
        ordered = sorted((i for i in parent if i not in known and i != index), key=lambda i: (
            self.rows[i].kind in visible_kinds, -self.rows[i].score,
            abs(_elapsed(self.rows[index], self.rows[i])), self.rows[i].ident,
        ))
        for other in ordered:
            path = []
            current = other
            while current != index and current not in known and current not in result:
                path.append(current)
                current = parent[current]
            if len(result) + len(path) <= limit:
                result.update(dict.fromkeys(reversed(path)))
            if len(result) == limit:
                break
        return list(result)

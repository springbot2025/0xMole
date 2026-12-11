"""Bounded read-only lookups over the current scene's normalized observations."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from time import monotonic

from .detection import Observation, Timeline, _link_score
from .evidence_paths import EvidencePaths
from .linux_ausearch import audit_wall_seconds
from .review_text import redact
from .source_search import FIELDS as SOURCE_FIELDS


MAX_RESULTS = 8
MAX_WINDOW_SECONDS = 300
DEFAULT_WINDOW_SECONDS = 120
MAX_SCAN = 128
MAX_LINK_KEYS = 32
ACCOUNT_LIFECYCLE_ROOTS = {"account-created", "account-created-and-used"}

_FIELDS = {
    "neighbors": {"tool", "anchor", "limit"},
    "trace": {"tool", "anchor", "limit"},
    "timeline": {"tool", "anchor", "limit", "seconds"},
    "literal": {"tool", "anchor", "limit", "seconds", "text"},
    "object": {"tool", "anchor", "limit", "seconds"},
    "source": {"tool", "anchor", "limit", "field"},
}
_EXACT_LINKS = {"guid", "pid", "artifact", "flow", "session", "zeek"}
_LINK_PRIORITY = {
    "guid": 6, "lineage": 6, "flow": 5, "zeek": 5, "pid": 4,
    "artifact": 3, "session": 2,
}
_HOST_EVENT_KINDS = {
    "process", "process_end", "file", "module", "flow", "auth", "service",
    "registry", "audit", "12", "13", "14", "22", "7045", "4697", "4103", "4104", "800",
}


def visible_fields(row: Observation) -> tuple[str, str, str]:
    return redact(row.activity[0])[:180], redact(row.activity[1])[:230], redact(row.parent_image)[:120]


def _contains(row: Observation, literal: str) -> bool:
    return any(literal in value.casefold() for value in visible_fields(row))


def _window_distance(anchor: Observation, other: Observation) -> float:
    if anchor.timestamp is not None and other.timestamp is not None:
        return abs(anchor.timestamp - other.timestamp)
    if anchor.audit_event and anchor.audit_event[:4] == other.audit_event[:4]:
        left, right = audit_wall_seconds(anchor.audit_event), audit_wall_seconds(other.audit_event)
        if left is not None and right is not None:
            return abs(left-right)
    return float("inf")


def _clock_position(row: Observation):
    if row.timestamp is not None:
        return row.host, row.timestamp
    wall = audit_wall_seconds(row.audit_event)
    return (row.audit_event[:4], wall) if wall is not None else None


def _same_audit_scope(anchor: Observation, other: Observation) -> bool:
    return not anchor.audit_event or not other.audit_event or anchor.audit_event[:4] == other.audit_event[:4]


class InvestigationTools:
    """Query observed data only. An anchor is a known packet alias, not an ID or a path."""

    def __init__(self, rows: list[Observation], timeline: Timeline,
                 paths: EvidencePaths | None = None, *, source=None, original_rows=None) -> None:
        self._rows = rows
        self._timeline = timeline
        self.paths = paths or EvidencePaths(rows, timeline)
        wanted = {ident for row in rows for ident in row.witnesses}
        wanted.update(ident for row in rows for ident, _ in row.account_links)
        wanted.update(ident for row in rows for ident in row.account_origin_ids)
        self._witness_ids = {row.ident: i for i, row in enumerate(rows) if row.ident in wanted} if wanted else {}
        self._host_times: dict[str | tuple, list[tuple[float, int]]] | None = None
        self._references = None
        self.source = source
        self._original_rows = original_rows
        self._retained = None
        self._discovered = {}
        self.source_matches = defaultdict(dict)

    def source_query(self, index, field, existing, limit, deadline):
        if self.source is None or not isinstance(field, str) or field not in SOURCE_FIELDS:
            return []
        if self._retained is None:
            self._retained = {row.ident: i for i, row in enumerate(self._rows)}
        known_ids = {self._rows[i].ident for i in existing}
        hits = self.source.query(self._rows[index].ident, field, self._retained, deadline, known=known_ids)
        if field == "record":
            return [index] if hits else []
        result = []
        for item, matched in hits:
            ident = item.row.ident
            if ident == self._rows[index].ident:
                continue
            other = self._retained.get(ident)
            if other is None:
                other = self._discovered.get(ident)
            if other is None:
                other = len(self._rows)
                self._discovered[ident] = other
                self._rows.append(item.row)
                # Legacy packet observers resolve aliases against the original scene list.
                if self._original_rows is not None and self._original_rows is not self._rows:
                    self._original_rows.append(item.row)
            if other not in existing:
                self.source_matches[other][index] = matched
                result.append(other)
                if len(result) == limit:
                    break
        return result

    def witnesses(self, index: int) -> list[int]:
        row = self._rows[index]
        indices = [i for ident in row.witnesses if (i := self._witness_ids.get(ident)) is not None and i != index]
        if row.review_role in ACCOUNT_LIFECYCLE_ROOTS:
            # This collector can join an audit stream with an authentication log. Keep
            # only the exact peers it bound to this host and account lifecycle.
            result = []
            for i in indices:
                peer = self._rows[i]
                if not row.host_identity or peer.host_identity != row.host_identity or not row.review_group:
                    continue
                same_group = peer.review_group == row.review_group and peer.review_role == "account-use-witness"
                # Existing account-audit evidence keeps its original review role and tactic policy.
                prior_operation = (peer.review_group[:1] == ("linux-account-audit",) and row.review_activity
                                   and peer.review_activity and row.review_activity[1] == peer.review_activity[1])
                # Kernel and authentication reports of one creation can open separate
                # review groups. Honor the reciprocal physical link in that case.
                if same_group or prior_operation or index in self.account_links(i):
                    result.append(i)
            return result
        return [i for i in indices if _same_audit_scope(row, self._rows[i])]

    def account_links(self, index: int) -> dict[int, str]:
        row = self._rows[index]
        return {i: relation for ident, relation in row.account_links
                if (i := self._witness_ids.get(ident)) is not None and i != index and row.host_identity
                and self._rows[i].host_identity == row.host_identity}

    def account_origins(self, index: int) -> list[int]:
        row = self._rows[index]
        return [i for ident in row.account_origin_ids if (i := self._witness_ids.get(ident)) is not None
                and i != index and row.host_identity and self._rows[i].host_identity == row.host_identity]

    def query(self, request: dict, known: dict[str, int], *, deadline: float) -> list[int]:
        """Return at most eight new scene indices. Malformed or expired requests do no work."""
        if not isinstance(request, dict) or monotonic() >= deadline:
            return []
        tool = request.get("tool")
        alias = request.get("anchor")
        if not isinstance(tool, str) or tool not in _FIELDS or not isinstance(alias, str):
            return []
        if request.keys() - _FIELDS[tool]:
            return []
        index = known.get(alias)
        limit = request.get("limit", MAX_RESULTS)
        if type(index) is not int or not 0 <= index < len(self._rows):
            return []
        if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
            return []
        existing = set(known.values())
        if tool == "source":
            return self.source_query(index, request.get("field", "auto"), existing, limit, deadline)
        if tool in {"neighbors", "trace"}:
            related = (*self.account_origins(index), *self.witnesses(index), *self.account_links(index))
            verified = list(dict.fromkeys(i for i in related if i not in existing))[:limit]
            remaining = limit - len(verified)
            if remaining:
                lookup = self._neighbors if tool == "neighbors" else self.paths.trace
                verified.extend(lookup(index, existing.union(verified), remaining, deadline))
            return verified

        seconds = request.get("seconds", DEFAULT_WINDOW_SECONDS)
        if type(seconds) is not int or not 1 <= seconds <= MAX_WINDOW_SECONDS:
            return []
        if tool == "object":
            row = self._rows[index]
            references = [key for key in row.review_keys if key[0] == "native-reference"]
            if references:
                if self._references is None:
                    self._references = defaultdict(list)
                    for i, candidate in enumerate(self._rows):
                        for key in candidate.review_keys:
                            if key[0] == "native-reference":
                                self._references[key].append(i)
                peers = {i for key in references for i in self._references[key] if i not in existing}
                return sorted(peers,key=lambda i:(_window_distance(row,self._rows[i]),self._rows[i].ident))[:limit]
            if row.review_role not in {"audit-fragment-review", "defender-state-review", "linux-history-request"} or not row.activity[1]:
                return []
            return self._time_query(index, seconds, existing, limit, "", deadline, exact_target=row.activity[1])
        literal = ""
        if tool == "literal":
            text = request.get("text")
            if (not isinstance(text, str) or len(text) > 80 or
                    len(text.strip()) < 3 or not text.isprintable()):
                return []
            literal = text.strip().casefold()
            if not _contains(self._rows[index], literal):
                return []
        return self._time_query(index, seconds, existing, limit, literal, deadline)

    def _neighbors(self, index: int, existing: set[int], limit: int,
                   deadline: float) -> list[int]:
        anchor = self._rows[index]
        keys = [(key, False, False) for key in anchor.keys if key[0] in _EXACT_LINKS]
        keys.extend((key, False, True) for key in anchor.parents if key[0] in {"guid", "pid"})
        if anchor.kind == "process":
            keys.extend((key, True, True) for key in anchor.keys if key[0] in {"guid", "pid"})
        keys.sort(key=lambda item: -_LINK_PRIORITY["lineage" if item[2] else item[0][0]])
        links = {i: 8 for i in self.paths.ecar.neighbors(index) if i not in existing}
        scanned = 0
        for key, child, lineage in keys[:MAX_LINK_KEYS]:
            if monotonic() >= deadline or scanned >= MAX_SCAN:
                break
            neighbors = self._timeline.near(anchor, key, child=child, parent_key=lineage and not child)
            for other_index in neighbors[:MAX_SCAN - scanned]:
                scanned += 1
                if other_index in existing or other_index == index:
                    continue
                other = self._rows[other_index]
                if key[0] not in {"flow", "zeek"} and not self.paths.same_host(anchor, other):
                    continue
                if not self.paths.ecar.permits_pid(index, other_index,
                                                   "lineage" if lineage else key[0], self._rows):
                    continue
                if lineage:
                    if not child and other.kind != "process":
                        continue
                    rank = _LINK_PRIORITY["lineage"]
                else:
                    session_pair = key[0] == "session" and {anchor.kind, other.kind} == {"auth", "process"}
                    if not session_pair and _link_score(anchor, other, key[0]) <= 0:
                        continue
                    rank = _LINK_PRIORITY[key[0]]
                links[other_index] = max(links.get(other_index, 0), rank)
        if monotonic() >= deadline:
            return []
        return sorted(links, key=lambda other: (
            -links[other], self._rows[other].kind == anchor.kind, -self._rows[other].score,
            _window_distance(anchor, self._rows[other]), self._rows[other].ident,
        ))[:limit]

    def _time_index(self, deadline: float) -> dict[str | tuple, list[tuple[float, int]]] | None:
        if self._host_times is not None:
            return self._host_times
        times = defaultdict(list)
        for index, row in enumerate(self._rows):
            if index % 1024 == 0 and monotonic() >= deadline:
                return None
            if row.host and (row.kind in _HOST_EVENT_KINDS or row.signals or row.score >= 50):
                position = _clock_position(row)
                if position is not None:
                    scope, stamp = position
                    times[scope].append((stamp, index))
        for occurrences in times.values():
            if monotonic() >= deadline:
                return None
            occurrences.sort()
        self._host_times = times
        return times

    def _time_query(self, index: int, seconds: int, existing: set[int], limit: int,
                    literal: str, deadline: float, *, exact_target: str = "") -> list[int]:
        anchor = self._rows[index]
        position = _clock_position(anchor)
        if not anchor.host or position is None:
            return []
        scope, stamp = position
        by_host = self._time_index(deadline)
        if by_host is None:
            return []
        times = by_host.get(scope, [])
        low = bisect_left(times, (stamp - seconds, -1))
        high = bisect_right(times, (stamp + seconds, len(self._rows)))
        right = bisect_left(times, (stamp, -1), low, high)
        left = right - 1
        candidates = []
        # Exact matching on a known name or path can reach past a burst of
        # unrelated events. Its scan window remains scoped to one host.
        for _ in range(3072 if literal or exact_target else MAX_SCAN):
            if monotonic() >= deadline:
                return []
            if left < low and right >= high:
                break
            if right >= high or left >= low and stamp - times[left][0] <= times[right][0] - stamp:
                _, other = times[left]
                left -= 1
            else:
                _, other = times[right]
                right += 1
            peer = self._rows[other]
            if (other != index and other not in existing and self.paths.same_host(anchor, peer)
                    and _same_audit_scope(anchor, peer)
                    and (not exact_target or peer.activity[1] == exact_target)
                    and (not literal or _contains(peer, literal))):
                candidates.append(other)
        return sorted(candidates, key=lambda other: (
            self._rows[other].kind == anchor.kind, -self._rows[other].score,
            _window_distance(anchor, self._rows[other]), self._rows[other].ident,
        ))[:limit]

"""Recognize failed TCP address sweeps in passive Zeek connection records."""

from __future__ import annotations
from .event import zeek_sensor

from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import ip_address
from math import isfinite
from typing import TYPE_CHECKING

from .connection_context import EMPTY_COUNT, ESTABLISHED, FAILED, _integer, _network_address, _safe_uid

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


WINDOW = 90
MIN_PEERS = 25
SIGNAL = ("TA0007", 83, "failed-tcp-address-sweep-on-one-service")


@dataclass(frozen=True, slots=True)
class ScanFact:
    scope: tuple[str, str, int, int]
    peer: int
    uid: str
    state: str


@lru_cache(maxsize=4096)
def _peer(value):
    addr = _network_address(value)
    if addr:
        endpoint = ip_address(addr)
        return int(endpoint), endpoint.version
    return None


def network_scan_fact(event: Event) -> ScanFact | None:
    if (event.source != "zeek" or not event.path.endswith("/conn.json") or
            event.timestamp is None or not isfinite(event.timestamp)):
        return None
    fields = event.fields
    if fields.get("proto") not in {"tcp", "6"} and (fields.get("proto") or fields.get("ip_proto") != "6"):
        return None
    state = fields.get("conn_state", "")
    if state not in FAILED and state not in ESTABLISHED:
        return None
    if state in FAILED:
        if (any(fields.get(k, "") not in EMPTY_COUNT for k in ("orig_bytes", "resp_bytes", "missed_bytes"))
                or fields.get("service", "") not in {"", "-"}):
            return None
        history = fields.get("history", "")
        if history not in {"", "-"} and (
                "s" not in history or set(history) - (set("st") if state == "s0" else set("srt"))
                or state == "rej" and "r" not in history):
            return None
    peer = _peer(event.dst_ip)
    client = _network_address(event.src_ip)
    port = _integer(fields.get("id.resp_p", ""))
    uid = fields.get("uid", "")
    if (not client or peer is None or _peer(client) == peer or not port or port > 65535
            or uid in {"", "-", "null"} or len(uid) > 90 or not uid.isascii() or not _safe_uid(uid)):
        return None
    return ScanFact((zeek_sensor(event), client, port, peer[1]), peer[0], uid, state)


def _classify_group(batch, family):
    # Remove recurring service peers before testing breadth. A destination that
    # connected successfully in this trace or repeatedly failed over distant
    # intervals cannot establish a first-contact scanning pattern.
    batch.sort(key=lambda entry: (entry[0].timestamp, entry[0].ident))
    known = set()
    first = {}
    seen_uids = set()
    unique = []
    for row, fact in batch:
        if fact.uid in seen_uids:
            continue
        seen_uids.add(fact.uid)
        unique.append((row, fact))
        initial, _ = first.setdefault(fact.peer, (row, fact))
        if fact.state in ESTABLISHED or row.timestamp - initial.timestamp > 2 * WINDOW:
            known.add(fact.peer)
    if len(first) - len(known) < MIN_PEERS:
        return
    contacts = list(first.values())
    prefixes = Counter()
    states = Counter()
    shifts = 8 if family == 4 else 64
    steps = [0] * len(contacts)
    adjacent = failures = start = emitted = 0
    matched_peers = set()
    for end, (row, fact) in enumerate(contacts):
        if end and abs(fact.peer - contacts[end - 1][1].peer) == 1:
            steps[end] = 1
        adjacent += steps[end]
        if fact.peer not in known:
            failures += 1
            prefixes[fact.peer >> shifts] += 1
            states[fact.state] += 1
        while row.timestamp - contacts[start][0].timestamp > WINDOW:
            _, old = contacts[start]
            if old.peer not in known:
                failures -= 1
                states[old.state] -= 1
                prefix = old.peer >> shifts
                prefixes[prefix] -= 1
                if not prefixes[prefix]:
                    del prefixes[prefix]
            start += 1
            adjacent -= steps[start]
        total = end + 1 - start
        # Compare distinct first contacts. TCP retries to the same peer do
        # not count as a new discovery attempt or a separate successful peer.
        if failures < MIN_PEERS or failures * 5 < total * 4:
            continue
        dispersed = len(prefixes) >= 8
        ascending_or_descending = adjacent * 3 >= (total - 1) * 2
        if not dispersed and not (ascending_or_descending and states["s0"] and states["rej"]):
            continue
        for index in range(max(start, emitted), end + 1):
            _, matched = contacts[index]
            if matched.peer not in known:
                matched_peers.add(matched.peer)
        emitted = end + 1
    for row, fact in unique:
        if fact.peer in matched_peers and row.timestamp - first[fact.peer][0].timestamp <= WINDOW:
            row.corroborated_signals.append(SIGNAL)


def refine_network_scans(records: list[tuple[Observation, ScanFact]]) -> None:
    groups = defaultdict(list)
    for row, fact in records:
        groups[fact.scope].append((row, fact))
    for scope, batch in groups.items():
        if len(batch) >= MIN_PEERS:
            _classify_group(batch, scope[-1])

"""Summarize bounded TCP retry episodes for review of passive Zeek observations."""

from __future__ import annotations
from .event import zeek_sensor

from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import IPv6Address, ip_address
from math import isfinite
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


ESTABLISHED = {"sf", "s1", "s2", "s3", "rsto", "rstr"}
FAILED = {"s0", "rej"}
EMPTY_COUNT = {"", "-", "0"}
MIN_PAYLOAD_BYTES = 32
MAX_IDLE_SECONDS = 4 * 60
MAX_SESSION_SECONDS = 12 * 3600
MAX_EPISODE_SECONDS = 24 * 3600
MAX_ROUTE_RECORDS = 2048
MAX_EPISODES = 12
MAX_ROLE_EXCERPTS = 4


@dataclass(frozen=True, slots=True)
class ConnectionFact:
    route: tuple[str, ...]
    uid: str
    source_port: int
    role: str
    state: str
    duration: float | None
    orig_bytes: int | None
    resp_bytes: int | None
    missed_bytes: int | None
    service: str = ""


@dataclass(slots=True)
class Episode:
    established: list[tuple[Observation, ConnectionFact]]
    retries: list[tuple[Observation, ConnectionFact]]
    between: list[tuple[Observation, ConnectionFact]]
    group: tuple[str, ...]


def _integer(value: str) -> int | None:
    if 0 < len(value) <= 18 and value.isascii() and value.isdecimal():
        return int(value)
    return None


def _seconds(value: str) -> float | None:
    if not value or len(value) > 24:
        return None
    try:
        duration = float(value)
    except ValueError:
        return None
    return duration if isfinite(duration) and duration > 0 else None


@lru_cache(maxsize=4096)
def _network_address(value: str) -> str:
    try:
        address = ip_address(value)
    except ValueError:
        return ""
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        return ""
    return str(address)


def flow_identity(event):
    """Preserve source-to-destination direction and different TCP/UDP socket namespaces."""
    fields = event.fields

    def values(names):
        return {fields[k] for k in names if fields.get(k) not in {None, "", "-", "(null)", "null"}}

    def port(names):
        numbers = {_integer(s) for s in values(names)}
        if len(numbers) == 1:
            value, = numbers
            if value and value <= 65535:
                return str(value)
        return ""

    addresses = []
    for reported, names in ((event.src_ip, ("sourceip", "src_ip", "id.orig_h")),
                            (event.dst_ip, ("destinationip", "dst_ip", "dest_ip", "destination_ip", "id.resp_h"))):
        choices = {_network_address(s) for s in values(names) | {reported}}
        if len(choices) != 1 or "" in choices:
            return ()
        addresses.append(choices.pop())
    sport = port(("src_port", "sourceport", "id.orig_p"))
    dport = port(("dst_port", "dest_port", "destination_port", "destinationport", "id.resp_p"))
    if not sport or not dport:
        return ()
    protocol = {"6": "tcp", "tcp": "tcp", "17": "udp", "udp": "udp"}
    transports = {protocol.get(s) for s in values(("proto", "ip_proto", "protocol", "l4protocol"))}
    if None in transports or len(transports) > 1:
        return ()
    key = ("flow", addresses[0], sport, addresses[1], dport)
    return (*key, transports.pop()) if transports else key


def connection_fact(event: Event) -> ConnectionFact | None:
    """Classify only TCP connection observations with an exact sensor-scoped identity."""
    if event.source != "zeek" or not event.path.endswith("/conn.json") or event.timestamp is None:
        return None
    fields = event.fields
    protocol = fields.get("proto", "")
    if protocol not in {"tcp", "6"} and (protocol or fields.get("ip_proto") != "6"):
        return None
    sensor = zeek_sensor(event)
    src = _network_address(event.src_ip)
    dst = _network_address(event.dst_ip)
    sport = _integer(fields.get("id.orig_p", ""))
    dport = _integer(fields.get("id.resp_p", ""))
    uid = fields.get("uid", "")
    if (not sensor or not src or not dst or src == dst or not sport or not dport or
            sport > 65535 or dport > 65535 or uid in {"", "-", "null"} or
            len(uid) > 90 or not uid.isascii() or not _safe_uid(uid)):
        return None

    state = fields.get("conn_state", "")
    orig = fields.get("orig_bytes", "")
    resp = fields.get("resp_bytes", "")
    orig_bytes, resp_bytes = _integer(orig), _integer(resp)
    if state in FAILED and orig in EMPTY_COUNT and resp in EMPTY_COUNT:
        role = "retry"
    elif (state in ESTABLISHED and orig_bytes is not None and resp_bytes is not None and
          min(orig_bytes, resp_bytes) >= MIN_PAYLOAD_BYTES):
        role = "established"
    else:
        return None
    service = fields.get("service", "")
    if service in {"-", "null"} or not service.isascii() or not service.isprintable():
        service = ""
    return ConnectionFact(
        route=(sensor, src, dst, str(dport), "tcp"), uid=uid, source_port=sport,
        role=role, state=state, duration=_seconds(fields.get("duration", "")),
        orig_bytes=orig_bytes, resp_bytes=resp_bytes,
        missed_bytes=_integer(fields.get("missed_bytes", "")), service=service[:28],
    )


def _safe_uid(uid: str) -> bool:
    return all(char.isalnum() or char in "-_" for char in uid)


def _stamp(row: Observation) -> float:
    assert row.timestamp is not None
    return row.timestamp


def _episodes(items: list[tuple[Observation, ConnectionFact]]):
    seen_uids = set()
    seen_attempts = set()
    episode = []
    started = occupied_until = 0.0
    for row, fact in sorted(items, key=lambda item: (_stamp(item[0]), item[0].ident)):
        stamp = _stamp(row)
        # Repeated ingestion of a Zeek UID is not another attempt.
        token = (fact.source_port, stamp, fact.role)
        if fact.uid in seen_uids or token in seen_attempts:
            continue
        seen_uids.add(fact.uid)
        seen_attempts.add(token)
        if episode and (stamp - occupied_until > MAX_IDLE_SECONDS or stamp - started > MAX_EPISODE_SECONDS):
            yield episode
            episode = []
        if not episode:
            started = occupied_until = stamp
        episode.append((row, fact))
        occupied = min(MAX_SESSION_SECONDS, fact.duration or 0.0) if fact.role == "established" else 0.0
        occupied_until = max(occupied_until, stamp + occupied)
    if episode:
        yield episode


def _candidate(entries: list[tuple[Observation, ConnectionFact]]) -> Episode | None:
    established = [(row, fact) for row, fact in entries if fact.role == "established"]
    retries = [(row, fact) for row, fact in entries if fact.role == "retry"]
    if (len(established) < 2 or len(retries) < 2 or len(retries) * 4 < len(entries) or
            len({fact.source_port for _, fact in established}) < 2):
        return None
    start, end = _stamp(established[0][0]), _stamp(established[-1][0])
    between = [(row, fact) for row, fact in retries if start < _stamp(row) < end]
    if not between:
        return None
    first = entries[0][1]
    return Episode(established, retries, between, ("connection-retry", *first.route, first.uid))


def _sample(entries: list[tuple[Observation, ConnectionFact]], size: int):
    if len(entries) <= size:
        return entries
    return [entries[round(i * (len(entries) - 1) / (size - 1))] for i in range(size)]


def _event_note(fact: ConnectionFact) -> str:
    counts = (
        f"origin payload {fact.orig_bytes if fact.orig_bytes is not None else 'unavailable'} B, "
        f"peer payload {fact.resp_bytes if fact.resp_bytes is not None else 'unavailable'} B"
    )
    details = [fact.state.upper(), counts]
    if fact.duration is not None:
        details.append(f"duration {fact.duration:.3g}s")
    if fact.service:
        details.append(f"service {fact.service}")
    if fact.missed_bytes:
        details.append(f"{fact.missed_bytes} capture-missed B")
    return "; ".join(details)


def _annotate(episode: Episode) -> None:
    established = _sample(episode.established, MAX_ROLE_EXCERPTS)
    retries = _sample(episode.retries, MAX_ROLE_EXCERPTS)
    review_priority = 55 + min(len(episode.established), 4) + min(len(episode.between), 4)
    if not any(item[0] is match[0] for item in retries for match in episode.between):
        retries[-1] = episode.between[0]
    for row, fact in [*established, *retries]:
        if row.review_group:
            continue
        _, src, dst, dport, protocol = fact.route
        row.review_group = episode.group
        row.review_role = fact.role
        row.review_signals.append(("", review_priority if fact.role == "established" else review_priority - 4,
                                   "context-tcp-retry-episode"))
        row.review_activity = (
            f"{protocol} [{src}]:{fact.source_port} -> [{dst}]:{dport}", _event_note(fact),
        )
        row.review_note = (
            f"Same sensor and TCP route: {len(episode.established)} bidirectional sessions, "
            f"{len(episode.retries)} no-reply or refused attempts; "
            f"{len(episode.between)} attempts between established sessions. "
            "Endpoint behavior is unverified."
        )


def refine_connections(records: list[tuple[Observation, ConnectionFact]]) -> None:
    """Offer cold-route retry context without changing deterministic detection signals."""
    routes: dict[tuple[str, ...], list[tuple[Observation, ConnectionFact]]] = defaultdict(list)
    for row, fact in records:
        if row.timestamp is not None and len(routes[fact.route]) <= MAX_ROUTE_RECORDS:
            routes[fact.route].append((row, fact))
    candidates = []
    for items in routes.values():
        if not 4 <= len(items) <= MAX_ROUTE_RECORDS:
            continue
        established_only = 0
        for episode in _episodes(items):
            if established_only >= 2:
                # Recurring established use was observed before this episode.
                break
            if all(fact.role == "established" for _, fact in episode):
                established_only += 1
            if candidate := _candidate(episode):
                candidates.append(candidate)
    ranked = sorted(candidates, key=lambda item: (
        -min(len(item.established), MAX_ROLE_EXCERPTS),
        -min(len(item.between), MAX_ROLE_EXCERPTS),
        _stamp(item.established[0][0]), item.group,
    ))
    for episode in ranked[:MAX_EPISODES]:
        _annotate(episode)

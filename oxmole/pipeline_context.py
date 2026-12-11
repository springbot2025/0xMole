"""Corroborate restricted Linux archive transfers with endpoint and network evidence."""

from __future__ import annotations
from .event import zeek_sensor

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import IPv6Address, ip_address, ip_network
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


SENSITIVE_ROOTS = {"srv", "home", "data", "opt", "var"}
SENSITIVE_DIRECTORIES = {"private", "restricted", "confidential"}
DATA_SUFFIXES = (".csv", ".tsv", ".json", ".jsonl", ".sql", ".db", ".sqlite",
                 ".parquet", ".xlsx", ".xml")
ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".7z", ".gz")
NON_EXTERNAL = tuple(map(ip_network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)))
MIN_BODY = 4096
READ_TO_STAGE_SECONDS = 120
STAGE_TO_FLOW_SECONDS = 120
FLOW_TO_HTTP_SECONDS = 12
HTTP_TO_CONN_SECONDS = 20
HISTORY_INTERVAL = 900


@dataclass(frozen=True, slots=True)
class PipelineFact:
    kind: str
    actor: tuple[str, ...] = ()
    route: tuple[str, ...] = ()
    sensor_uid: tuple[str, ...] = ()
    byte_count: int = 0
    endpoint: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Upload:
    flow: Observation
    http: Observation
    conn: Observation
    fact: PipelineFact
    body: int
    destination: tuple[str, ...]


def _count(value: str) -> int:
    if value and len(value) <= 15 and value.isascii() and value.isdecimal():
        return int(value)
    return 0


@lru_cache(maxsize=4096)
def _address(value: str) -> tuple[str, bool]:
    try:
        address = ip_address(value)
    except ValueError:
        return "", False
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address), not any(address in network for network in NON_EXTERNAL)


def _route(event: Event, fields: dict[str, str], ecar: bool) -> tuple[str, ...]:
    transport = fields.get("protocol") or fields.get("proto")
    if transport and transport not in {"tcp", "6"}:
        return ()
    source, _ = _address(event.src_ip)
    destination, external = _address(event.dst_ip)
    source_port = _count(fields.get("src_port" if ecar else "id.orig_p", ""))
    destination_port = _count(fields.get("dst_port" if ecar else "id.resp_p", ""))
    if (not source or not destination or not external or source == destination or
            not 0 < source_port <= 65535 or not 0 < destination_port <= 65535):
        return ()
    return source, str(source_port), destination, str(destination_port)


def _restricted_data(path: str) -> bool:
    parts = path.split("/")
    return (path.startswith("/") and len(parts) >= 4 and parts[1] in SENSITIVE_ROOTS and
            any(part in SENSITIVE_DIRECTORIES for part in parts[2:-1]) and
            path.endswith(DATA_SUFFIXES))


def pipeline_fact(event: Event) -> PipelineFact | None:
    """Keep only observed endpoint operations or successful upload records."""
    if event.timestamp is None:
        return None
    fields = event.fields
    if event.source == "ecar" and event.host and event.pid and event.image.startswith("/"):
        actor = (event.host, event.pid, event.image, event.user, event.process_guid)
        if event.object_type == "file":
            if (event.action == "read" and _count(fields.get("bytes_read", "")) > 0 and
                    _restricted_data(event.target)):
                return PipelineFact("read", actor=actor)
            if (event.action == "create" and event.target.startswith("/") and
                    event.target.endswith(ARCHIVE_SUFFIXES)):
                size = _count(fields.get("bytes_written", "") or fields.get("size", ""))
                if size >= MIN_BODY:
                    return PipelineFact("stage", actor=actor, byte_count=size)
        if (event.object_type == "flow" and event.action == "connect" and
                fields.get("direction") == "outbound"):
            if route := _route(event, fields, ecar=True):
                return PipelineFact("flow", actor=actor, route=route)
        return None

    if event.source != "zeek":
        return None
    sensor, filename = zeek_sensor(event), event.path.rpartition("/")[2]
    uid = fields.get("uid", "")
    if not uid or filename not in {"http.json", "conn.json"}:
        return None
    if filename == "http.json":
        status = _count(fields.get("status_code", "") or fields.get("status", ""))
        size = _count(fields.get("request_body_len", ""))
        if fields.get("method") not in {"post", "put"} or not 200 <= status < 300 or size < MIN_BODY:
            return None
        host = fields.get("host", "")
        path = fields.get("uri", "").partition("?")[0]
        route = _route(event, fields, ecar=False)
        if route and host and path.startswith("/"):
            return PipelineFact("http", route=route, sensor_uid=(sensor, uid),
                                byte_count=size, endpoint=(host, path))
    if filename == "conn.json":
        size = _count(fields.get("orig_bytes", ""))
        if fields.get("conn_state") == "sf" and size >= MIN_BODY:
            if route := _route(event, fields, ecar=False):
                return PipelineFact("conn", route=route, sensor_uid=(sensor, uid), byte_count=size)
    return None


def _stamp(row: Observation) -> float:
    assert row.timestamp is not None
    return row.timestamp


def _fact_time(entry: tuple[Observation, PipelineFact]) -> float:
    return _stamp(entry[0])


def _interval(entries: list[tuple[Observation, PipelineFact]], start: float,
              end: float) -> list[tuple[Observation, PipelineFact]]:
    lower = bisect_left(entries, start, key=_fact_time)
    upper = bisect_right(entries, end, lo=lower, key=_fact_time)
    # Ambiguous high-frequency identities are excluded from exact attribution.
    return entries[lower:upper] if upper - lower <= 32 else []


def _uploads(records: list[tuple[Observation, PipelineFact]]) -> list[Upload]:
    http: dict[tuple, list[tuple[Observation, PipelineFact]]] = defaultdict(list)
    connections: dict[tuple, list[tuple[Observation, PipelineFact]]] = defaultdict(list)
    for row, fact in records:
        if fact.kind == "http":
            http[fact.route].append((row, fact))
        elif fact.kind == "conn":
            connections[fact.route, fact.sensor_uid].append((row, fact))
    for index in (http, connections):
        for items in index.values():
            items.sort(key=_fact_time)

    result = []
    for flow, fact in records:
        if fact.kind != "flow" or not (requests := http.get(fact.route)):
            continue
        observed = _stamp(flow)
        complete = []
        for request, http_fact in _interval(requests, observed - FLOW_TO_HTTP_SECONDS,
                                             observed + FLOW_TO_HTTP_SECONDS):
            stamp = _stamp(request)
            peers = _interval(connections.get((fact.route, http_fact.sensor_uid), []),
                              stamp - HTTP_TO_CONN_SECONDS, stamp + HTTP_TO_CONN_SECONDS)
            matching = [conn for conn, other in peers
                        if http_fact.byte_count <= other.byte_count <= 2 * http_fact.byte_count + 8192]
            if len(matching) == 1:
                destination = (fact.route[2], fact.route[3], *http_fact.endpoint)
                complete.append(Upload(flow, request, matching[0], fact, http_fact.byte_count, destination))
        if len(complete) == 1:
            result.append(complete[0])
    return result


def _recurring_route(upload: Upload, history: list[float]) -> bool:
    """Abstain on an observed recurring upload route for the same process image and account."""
    end = bisect_right(history, _stamp(upload.flow) - HISTORY_INTERVAL)
    return end >= 2 and history[end - 1] - history[0] >= HISTORY_INTERVAL


def _lifecycle_starts(rows: list[Observation], actors: set[tuple[str, str]]) -> dict:
    boundaries: dict[tuple[str, str], list[float]] = defaultdict(list)
    for row in rows:
        if row.timestamp is None or row.kind not in {"process", "process_end"}:
            continue
        for key in row.keys:
            if key[0] == "pid" and (owner := (key[1], key[2])) in actors:
                boundaries[owner].append(row.timestamp)
    for items in boundaries.values():
        items.sort()
    return boundaries


def _ownership(upload: Upload) -> tuple[str, str, str]:
    actor = upload.fact.actor
    return actor[0], actor[2], actor[3]


def refine_pipelines(records: list[tuple[Observation, PipelineFact]], *,
                     rows: list[Observation] | None = None) -> None:
    """Promote complete read/stage/upload chains, with no external lookup."""
    reads: dict[tuple, list[tuple[Observation, PipelineFact]]] = defaultdict(list)
    archives: dict[tuple, list[tuple[Observation, PipelineFact]]] = defaultdict(list)
    for row, fact in records:
        if fact.kind == "read":
            reads[fact.actor].append((row, fact))
        elif fact.kind == "stage":
            archives[fact.actor].append((row, fact))
    if not reads or not archives:
        return
    for index in (reads, archives):
        for items in index.values():
            items.sort(key=_fact_time)

    uploads = _uploads(records)
    candidates = [upload for upload in uploads
                  if upload.fact.actor in reads and upload.fact.actor in archives]
    if not candidates:
        return
    history: dict[tuple, list[float]] = defaultdict(list)
    for upload in uploads:
        history[_ownership(upload), upload.destination].append(_stamp(upload.flow))
    for stamps in history.values():
        stamps.sort()
    actors = {(upload.fact.actor[0], upload.fact.actor[1]) for upload in candidates}
    boundaries = _lifecycle_starts(rows if rows is not None else [], actors)

    for upload in candidates:
        if _recurring_route(upload, history[_ownership(upload), upload.destination]):
            continue
        stamp = _stamp(upload.flow)
        actor = upload.fact.actor
        possible = _interval(archives[actor], stamp - STAGE_TO_FLOW_SECONDS, stamp)
        # Match the observed request body size to one finalized archive. Allow a
        # small framing difference, not an arbitrary transfer-sized coincidence.
        staged = [row for row, fact in possible
                  if abs(fact.byte_count - upload.body) <= min(512, int(fact.byte_count * 0.01))]
        if len(staged) != 1:
            continue
        archive = staged[0]
        when = _stamp(archive)
        restricted = _interval(reads[actor], when - READ_TO_STAGE_SECONDS, when)
        life = boundaries.get((actor[0], actor[1]), [])
        start = bisect_right(life, stamp)
        if start:
            restricted = [(row, fact) for row, fact in restricted if _stamp(row) >= life[start - 1]]
        if not restricted:
            continue
        restricted[-1][0].corroborated_signals.append(("TA0009", 83, "restricted-data-read-before-upload"))
        archive.corroborated_signals.append(("TA0009", 87, "staged-archive-matches-upload-size"))
        upload.flow.corroborated_signals.append(("TA0010", 87, "archive-actor-initiated-upload-flow"))
        upload.http.corroborated_signals.append(("TA0010", 91, "archive-upload-accepted-by-peer"))
        upload.conn.corroborated_signals.append(("TA0010", 83, "archive-upload-completed-connection"))

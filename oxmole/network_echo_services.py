"""Find externally initiated echo fan-out followed by first UDP service contacts on the same hosts."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from math import isfinite

from .connection_context import _integer, _network_address, _safe_uid
from .event import zeek_sensor
from .network_scan_context import WINDOW as ECHO_BURST_SECONDS


# A bounded incident horizon, also used by the existing repeated network-sweep collector.
FOLLOWUP_SECONDS = 3600
MIN_PAIRED_HOSTS = 4
MAX_RECORDS_PER_ORIGIN = 8192
MAX_CONTACTS = 65536
RECON = ('TA0043', 85, 'externally-initiated-echo-and-service-probes')


@dataclass(slots=True)
class Contact:
    row: object
    uid: str
    peer: str
    service: int  # Zero identifies an ICMP echo request, not a UDP port.
    request_bytes_per_packet: int
    answered: bool
    signature: tuple

    @property
    def at(self):
        return self.row.timestamp


def _native_contact(row, event, raw):
    if event.source != 'zeek' or not event.path.endswith('/conn.json'):
        return None
    f = event.fields
    proto = f.get('proto')
    if proto not in {'icmp', 'icmp6', 'icmpv6', 'udp'}:
        return None
    # These flags describe the monitored site. An RFC1918 address or a filename cannot establish this.
    if f.get('local_orig') != 'false' or f.get('local_resp') != 'true' or f.get('missed_bytes') != '0':
        return None
    uid = raw.get('uid')
    if (not isinstance(uid, str) or not 1 <= len(uid) <= 90 or not uid.isascii()
            or uid in {'-', 'null'} or not _safe_uid(uid) or row.timestamp is None or not isfinite(row.timestamp)):
        return None
    try:
        native_time = float(f.get('ts', ''))
    except (TypeError, ValueError, OverflowError):
        return None
    if native_time != row.timestamp:
        return None
    actor = _network_address(f.get('id.orig_h', ''))
    peer = _network_address(f.get('id.resp_h', ''))
    if not actor or not peer or actor == peer:
        return None
    v4 = ':' not in actor
    if v4 != (':' not in peer) or actor == '255.255.255.255' or peer == '255.255.255.255':
        return None
    sport = _integer(f.get('id.orig_p', ''))
    dport = _integer(f.get('id.resp_p', ''))
    requests = _integer(f.get('orig_pkts', ''))
    replies = _integer(f.get('resp_pkts', ''))
    if replies not in (0, 1) or not requests:
        return None
    size = 0
    if proto == 'udp':
        if (f.get('ip_proto', '17') != '17' or not sport or not dport or max(sport,dport) > 65535
                or sport == dport or f.get('service', '') not in {'', '-'}):
            return None
        sent = _integer(f.get('orig_bytes', ''))
        received = _integer(f.get('resp_bytes', ''))
        if not sent or sent % requests or received is None:
            return None
        # A single answered exchange or unanswered datagrams. Packet/byte counters and directional
        # history must agree. Equal average request sizes are a shape, never proof of equal contents.
        if replies:
            if requests != 1 or not received or raw.get('history') != 'Dd' or f.get('conn_state') != 'sf':
                return None
        elif received or raw.get('history') != 'D' or f.get('conn_state') != 's0':
            return None
        size = sent // requests
    else:
        expected_protocol = '1' if v4 else '58'
        if ((v4 and proto != 'icmp') or f.get('ip_proto', expected_protocol) != expected_protocol
                or sport != (8 if v4 else 128) or dport != 0 or requests != 1):
            return None
    sig = (native_time, actor, peer, proto, sport, dport, requests, replies, size,
           f.get('orig_bytes'), f.get('resp_bytes'), f.get('conn_state'), raw.get('history'))
    return (zeek_sensor(event), actor), Contact(row, uid, peer, dport, size, bool(replies), sig)


def _periodic(times):
    """Regular repeat polling makes the same service/peer unsuitable as first-contact evidence."""
    gaps = [b-a for a,b in zip(times,times[1:]) if b-a >= 60]
    return any(abs(a-b) <= 0.2 * min(a,b) for a,b in zip(gaps,gaps[1:]))


def _mixed_windows(echoes):
    """Find each real echo timestamp whose preceding window saw both response outcomes."""
    counts = defaultdict(lambda: [0, 0])
    for echo in echoes:
        counts[echo.at][int(echo.answered)] += 1
    times = sorted(counts)
    mixed = []
    first = replied = silent = 0
    for i, stamp in enumerate(times):
        silent += counts[stamp][0]
        replied += counts[stamp][1]
        while stamp-times[first] > ECHO_BURST_SECONDS:
            silent -= counts[times[first]][0]
            replied -= counts[times[first]][1]
            first += 1
        if silent and replied:
            mixed.append(i)
    return times, mixed


def _mark_common_windows(intervals, mixed, marked):
    """Overlapping windows must share at least four first contacts and both UDP outcomes."""
    if len(intervals) < MIN_PAIRED_HOSTS:
        return
    changes = defaultdict(lambda: [0, 0])
    for start, stop, _, udp in intervals:
        outcome = int(udp.answered)
        changes[start][outcome] += 1
        changes[stop][outcome] -= 1
    valid = []
    silent = replied = 0
    boundaries = sorted(changes)
    for i, stop in zip(boundaries, boundaries[1:]):
        silent += changes[i][0]
        replied += changes[i][1]
        if silent and replied and silent + replied >= MIN_PAIRED_HOSTS:
            pos = bisect_left(mixed, i)
            if pos < len(mixed) and mixed[pos] < stop:
                valid.append(mixed[pos])
    for start, stop, echo, udp in intervals:
        pos = bisect_left(valid, start)
        if pos < len(valid) and valid[pos] < stop:
            for observed in (echo, udp):
                if observed.uid not in marked:
                    marked.add(observed.uid)
                    observed.row.corroborated_signals.append(RECON)


def _mark(batch):
    echoes = defaultdict(list)
    services = defaultdict(list)
    for contact in sorted(batch, key=lambda e: (e.at, e.uid)):
        if contact.service:
            services[(contact.service, contact.peer)].append(contact)
        else:
            echoes[contact.peer].append(contact)
    # Retries, periodic health checks and stable peer relationships cannot supply distinct witnesses.
    fresh = sorted((hits[0] for hits in echoes.values() if len(hits) == 1), key=lambda e: (e.at, e.uid))
    if len(fresh) < MIN_PAIRED_HOSTS:
        return
    times, mixed = _mixed_windows(fresh)
    if not mixed:
        return
    by_shape = defaultdict(list)
    for (_,peer),contacts in services.items():
        if peer not in echoes or len(echoes[peer]) != 1 or _periodic([c.at for c in contacts]):
            continue
        echo = echoes[peer][0]
        udp = contacts[0]
        if not echo.at < udp.at <= echo.at + FOLLOWUP_SECONDS:
            continue
        # Every possible window end must include this peer's echo and precede its own UDP contact.
        start = bisect_left(times, echo.at)
        stop = min(bisect_right(times, echo.at+ECHO_BURST_SECONDS), bisect_left(times, udp.at))
        by_shape[(udp.service, udp.request_bytes_per_packet)].append((start, stop, echo, udp))
    marked = set()
    for intervals in by_shape.values():
        _mark_common_windows(intervals, mixed, marked)


class EchoServiceProbes:
    def __init__(self):
        self.contacts = {}

    def feed(self, row, event, record):
        if self.contacts is None:
            return
        native = _native_contact(row, event, record)
        if native is None:
            return
        origin, contact = native
        key = (origin[0], contact.uid)
        if key in self.contacts:
            previous = self.contacts[key]
            if previous is not None:
                prior = previous[1]
                if contact.signature != prior.signature:
                    self.contacts[key] = None
                elif contact.row.ident < prior.row.ident:
                    self.contacts[key] = native
            return
        if len(self.contacts) >= MAX_CONTACTS:
            # Never treat a truncated, input-order-dependent history as proof of first contact.
            self.contacts = None
            return
        self.contacts[key] = native

    def apply(self):
        if not self.contacts:
            return
        groups = defaultdict(list)
        for item in self.contacts.values():
            if item is not None:
                origin, contact = item
                groups[origin].append(contact)
        for batch in groups.values():
            if MIN_PAIRED_HOSTS*2 <= len(batch) <= MAX_RECORDS_PER_ORIGIN:
                _mark(batch)

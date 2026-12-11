"""Identify answered SSH probes during an independently observed public address sweep."""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import IPv4Address, IPv6Address
from typing import TYPE_CHECKING

from .connection_context import _integer, _seconds
from .network_scan_context import SIGNAL as SWEEP

if TYPE_CHECKING:
    from .detection import Observation
    from .network_scan_context import ScanFact


DISCOVERY = ('TA0007', 83, 'repeated-ssh-service-probes-during-public-sweep')


@lru_cache(maxsize=8192)
def _public_prefix(version, address):
    ip = (IPv4Address if version == 4 else IPv6Address)(address)
    if ip.is_global and not ip.is_multicast:
        return address >> (8 if version == 4 else 64)


@dataclass(slots=True)
class Exchange:
    row: Observation
    scan: ScanFact
    uid: str
    sport: int
    duration: float
    prefix: int


def _repeated(items, seconds, distinct, count):
    """Return the union of qualifying sliding windows in time order, once per item."""
    items.sort(key=lambda x: (x.row.timestamp, x.row.ident))
    keys = Counter()
    left = emitted = 0
    qualified = []
    for right, item in enumerate(items):
        keys[distinct(item)] += 1
        while item.row.timestamp - items[left].row.timestamp > seconds:
            key = distinct(items[left])
            keys[key] -= 1
            if keys[key] == 0:
                del keys[key]
            left += 1
        if len(keys) >= count:
            qualified.extend(items[max(left, emitted):right + 1])
            emitted = right + 1
    return qualified


class ServiceProbeCollector:
    def __init__(self, review=False):
        self.review = review
        self.ssh = defaultdict(list)
        self.irc = defaultdict(list)
        self.identities = Counter()
        self.long_ssh = set()
        self.sensor_by_source = {}
        self.mixed_sources = set()

    def feed(self, row, event, record, scan):
        if scan is None:
            return
        fields = event.fields
        source = scan.scope[:2]
        # A merged export may put different observers' identically addressed clients in one file.
        sensor = (fields.get('sensor_name') or fields.get('sensor') or fields.get('observer.name')
                  or fields.get('observer.hostname') or '')
        if self.sensor_by_source.setdefault(source, sensor) != sensor:
            self.mixed_sources.add(source)
        service = fields.get('service')
        if not (service == 'ssh' or self.review and service == 'irc'):
            return
        # Zeek history preserves packet direction with case; normalized event text does not.
        history = record.get('history')
        duration = _seconds(fields.get('duration', ''))
        uid = record.get('uid')
        sport = _integer(fields.get('id.orig_p', ''))
        prefix = _public_prefix(scan.scope[3], scan.peer)
        if (not isinstance(history, str) or not set('ShDd') <= set(history) <= set('SsHhAaDdFfRrTt')
                or not history.index('S') < history.index('h') < min(history.index('D'), history.index('d'))
                or fields.get('missed_bytes') != '0'
                or any((_integer(fields.get(k, '')) or 0) < 32 for k in ('orig_bytes', 'resp_bytes'))
                or any((_integer(fields.get(k, '')) or 0) < 3 for k in ('orig_pkts', 'resp_pkts'))
                or not duration or not sport or sport > 65535 or prefix is None or not isinstance(uid, str)):
            return
        # A fully closed short SSH exchange identifies an answering service. It does not report authentication.
        if service == 'ssh':
            if duration > 30:
                self.long_ssh.add((scan.scope, scan.peer))
                return
            if scan.state != 'sf':
                return
        if service == 'irc' and (scan.state not in {'sf', 's1', 's2', 's3', 'rsto', 'rstr'} or duration > 43200):
            return
        self.identities[(scan.scope[0], uid)] += 1
        exchange = Exchange(row, scan, uid, sport, duration, prefix)
        if service == 'ssh':
            self.ssh[scan.scope].append(exchange)
        else:
            self.irc[scan.scope[:2]].append(exchange)

    def _unique(self, rows):
        return [item for item in rows if self.identities[(item.scan.scope[0], item.uid)] == 1]

    def apply(self, scan_rows):
        if not self.ssh:
            return
        seeds = defaultdict(list)
        for row, scan in scan_rows:
            if scan.scope in self.ssh and SWEEP in row.corroborated_signals:
                prefix = _public_prefix(scan.scope[3], scan.peer)
                if prefix is not None:
                    seeds[scan.scope].append((row.timestamp, prefix))
        qualified = defaultdict(list)
        for scope, sweeps in seeds.items():
            if scope[:2] in self.mixed_sources:
                continue
            peers = defaultdict(list)
            pending = deque(sorted(sweeps))
            window = deque()
            prefixes = Counter()
            first, last = {}, {}
            for item in sorted(self._unique(self.ssh[scope]), key=lambda x: x.row.timestamp):
                now = item.row.timestamp
                first.setdefault(item.scan.peer, now)
                last[item.scan.peer] = now
                while pending and pending[0][0] < now:
                    stamp, prefix = pending.popleft()
                    window.append((stamp, prefix))
                    prefixes[prefix] += 1
                while window and now - window[0][0] > 120:
                    _, prefix = window.popleft()
                    prefixes[prefix] -= 1
                    if not prefixes[prefix]:
                        del prefixes[prefix]
                if len(prefixes) >= 8:
                    peers[item.scan.peer].append(item)
            bursts = []
            for peer, group in peers.items():
                # Established management sessions and recurring monitors are poor evidence of a new service probe.
                if (scope, peer) not in self.long_ssh and last[peer] - first[peer] <= 600:
                    bursts.extend(_repeated(group, 60, lambda x: x.sport, 4))
            for item in _repeated(bursts, 600, lambda x: x.prefix, 4):
                item.row.corroborated_signals.append(DISCOVERY)
                if not any(item.row.activity):
                    item.row.activity = ('SSH', 'bidirectional service exchange')
                qualified[scope[:2]].append(item)
        if self.review:
            for source, sessions in self.irc.items():
                probes = sorted(qualified.get(source, ()), key=lambda x: x.row.timestamp)
                times = [x.row.timestamp for x in probes]
                for session in self._unique(sessions):
                    i = bisect_left(times, session.row.timestamp)
                    if i < len(times) and times[i] <= session.row.timestamp + session.duration:
                        # Coexistence on one source address is context only. Never propagate a tactic across it.
                        row = session.row
                        row.review_note = ('Zeek identified bidirectional IRC during repeated SSH probes from this '
                                           'address. IRC commands and process identity are unobserved. '
                                           + row.review_note).strip()

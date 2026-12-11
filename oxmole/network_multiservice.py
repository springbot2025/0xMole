"""Corroborate repeated bursts of unanswered SYNs to separate public networks and services."""
from __future__ import annotations

from collections import Counter, defaultdict
from itertools import groupby

from .network_service_probes import _public_prefix


DISCOVERY = ('TA0007', 83, 'repeated-multiport-public-address-sweep')


def observer(event, record):
    fields = event.fields
    return fields.get("zeek_directory", event.path.rpartition("/")[0]), fields.get("zeek_observer", "")


class RepeatedMultiportScans:
    def __init__(self):
        self.failed = defaultdict(list)
        self.known = defaultdict(set)

    def feed(self, row, event, record, scan):
        if scan is None:
            return
        fields = event.fields
        origin = (observer(event, record), scan.scope[1], scan.scope[3])
        if scan.state != 's0':
            if scan.state not in {'rej','sh','shr'}:
                self.known[origin].add(scan.peer)
            return
        # Exactly one observed initial SYN with no responder packets. A missing payload counter in
        # a one-packet S0 log is possible. Missing packet counts or capture-loss values are ambiguous.
        if (record.get('history') != 'S' or fields.get('orig_pkts') != '1' or fields.get('resp_pkts') != '0'
                or fields.get('missed_bytes') != '0' or _public_prefix(scan.scope[3], scan.peer) is None):
            return
        self.failed[origin].append((row, scan))

    def apply(self):
        starts = defaultdict(list)
        for (sensor, client, family), rows in self.failed.items():
            ports = Counter(scan.scope[2] for _, scan in rows)
            if sum(total >= 10 for total in ports.values()) < 2:
                continue
            known = self.known[(sensor, client, family)]
            uid_count = Counter(scan.uid for _, scan in rows)
            peer_count = Counter(scan.peer for _, scan in rows)
            isolated = [(r, s) for r, s in rows if ports[s.scope[2]] >= 10 and s.peer not in known
                        and uid_count[s.uid] == 1 and peer_count[s.peer] == 1]
            isolated.sort(key=lambda item: item[0].timestamp)
            # Split at real idle gaps so a wall-clock bucket cannot divide a single burst.
            numbered = []
            batch = 0
            previous = None
            for row, scan in isolated:
                if previous is not None and row.timestamp - previous > 1:
                    batch += 1
                numbered.append((batch, row, scan))
                previous = row.timestamp
            bursts = []
            for _, grouped in groupby(numbered, key=lambda item: item[0]):
                burst = list(grouped)
                if len(burst) < 32 or burst[-1][1].timestamp - burst[0][1].timestamp > 3:
                    continue
                prefixes = defaultdict(set)
                for _, row, scan in burst:
                    prefixes[scan.scope[2]].add(_public_prefix(family, scan.peer))
                signature = tuple(sorted(p for p, networks in prefixes.items() if len(networks) >= 10))
                if len(signature) < 2 or len(set().union(*(prefixes[p] for p in signature))) < 32:
                    continue
                bursts.append((burst[0][1].timestamp, set(signature), prefixes, burst))
            matched = defaultdict(set)
            # Select only services independently repeated across two bursts. A third one-shot service
            # can coexist with the sweep; its rows cannot inherit the other two services' evidence.
            for i, (first, other) in enumerate(zip(bursts, bursts[1:])):
                common = first[1] & other[1]
                if len(common) < 2 or not 30 <= other[0]-first[0] <= 3600:
                    continue
                networks = [set().union(*(burst[2][p] for p in common)) for burst in (first,other)]
                if min(map(len,networks)) < 32 or len(networks[0] & networks[1]) > min(map(len,networks)) / 2:
                    continue
                matched[i].update(common)
                matched[i+1].update(common)
            for i, services in matched.items():
                stamp, _, _, group = bursts[i]
                starts[(sensor, client)].append(stamp)
                for _, row, scan in group:
                    if scan.scope[2] in services:
                        row.corroborated_signals.append(DISCOVERY)
        return starts

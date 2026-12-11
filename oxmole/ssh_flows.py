"""Look up passive IPFIX witnesses for the client sockets recorded by sshd."""

from collections import defaultdict
from ipaddress import ip_address
import sqlite3


def number(value, limit):
    if type(value) is int:
        return value if 0 < value <= limit else None
    if isinstance(value, str) and 0 < len(value) <= 15 and value.isascii() and value.isdecimal():
        value = int(value)
        return value if 0 < value <= limit else None
    return None


class SSHFlows:
    def __init__(self):
        self.db = None
        self.pending = []
        self.indexed = False

    def feed(self, record):
        if record.get("protocolIdentifier") not in (6, "6"):
            return
        port = number(record.get("destinationTransportPort"), 65535)
        if not port or (port != 22 and str(record.get("applicationName", "")).casefold() != "ssh"):
            return
        sport = number(record.get("sourceTransportPort"), 65535)
        start = number(record.get("flowStartMilliseconds"), 10**13)
        end = number(record.get("flowEndMilliseconds"), 10**13)
        if not sport or not start or not end or end < start:
            return
        if "biFlowStartMilliseconds" in record or "biFlowEndMilliseconds" in record:
            first = number(record.get("biFlowStartMilliseconds"), 10**13)
            last = number(record.get("biFlowEndMilliseconds"), 10**13)
            if not first or not last or not first <= start <= end <= last:
                return
            start, end = first, last
        families = [v for v in ("4", "6") if record.get("sourceIPv" + v + "Address")
                    or record.get("destinationIPv" + v + "Address")]
        if len(families) != 1:
            return
        v = families[0]
        try:
            src, dst = (ip_address(record.get(k + "IPv" + v + "Address")) for k in ("source", "destination"))
        except ValueError:
            return
        if src.version != int(v) or dst.version != int(v) or src == dst or any(
                a.is_unspecified or a.is_multicast or a.is_loopback for a in (src, dst)):
            return
        sensor = str(record.get("_source_path", "")).replace("\\", "/").rpartition("/")[0]
        domain = str(record.get("observationDomainId", ""))[:128]
        exporter = str(record.get("exporterIPv4Address", record.get("exporterIPv6Address", "")))[:128]
        self.pending.append((str(src), sport, start, end, sensor, domain, exporter, str(dst), port))
        if len(self.pending) >= 1024:
            self.flush()

    def flush(self):
        if not self.pending:
            return
        if self.db is None:
            self.db = sqlite3.connect("")
            self.db.execute("CREATE TABLE flow(src,sport,start,end,sensor,domain,exporter,dst,port)")
        self.db.executemany("INSERT INTO flow VALUES(?,?,?,?,?,?,?,?,?)", self.pending)
        self.pending.clear()

    def corroborate(self, burst):
        self.flush()
        if self.db is None:
            return set()
        if not self.indexed:
            self.db.execute("CREATE INDEX socket_clock ON flow(src,sport,start)")
            self.indexed = True
        matches = defaultdict(list)
        ports = defaultdict(set)
        for row, attempt in burst:
            stamp = attempt.received if attempt.received is not None else attempt.timestamp
            tick = round(stamp * 1000)
            # The receiver and exporter are separate clocks. Allow timestamp quantization,
            # then require repeated independent tuple/time matches to the same destination.
            witness = self.db.execute(
                "SELECT sensor,domain,exporter,dst,port FROM flow WHERE src=? AND sport=? "
                "AND start<=? AND end>=? LIMIT 2",
                (attempt.source_ip, int(attempt.peer_port), tick + 2000, tick - 2000)
            ).fetchall()
            if len(witness) == 1:
                route = witness[0]
                ports[route].add(attempt.peer_port)
                matches[route].append(row.ident)
        if not ports:
            return set()
        route = max(ports, key=lambda key: len(ports[key]))
        count = len(ports[route])
        if count < 8 or count * 10 < 9 * sum(map(len, ports.values())):
            return set()
        return set(matches[route])

    def close(self):
        self.pending.clear()
        if self.db is not None:
            self.db.close()

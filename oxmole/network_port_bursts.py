"""Identify synchronous internal TCP service probes and separately scoped outbound traffic."""

from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import ip_address, ip_network
from itertools import groupby
import math

from .connection_context import _integer, _safe_uid
from .event import zeek_sensor


PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
MAX_CONNECTIONS = 65536
MAX_PER_GROUP = 4096


@lru_cache(maxsize=8192)
def _scope(address):
    try:
        ip = ip_address(address)
    except ValueError:
        return ""
    if ip.is_multicast or ip.is_link_local or "%" in address:
        return ""
    if any(ip in net for net in PRIVATE):
        return "private"
    return "external" if ip.is_global else ""


@dataclass(slots=True)
class Connection:
    row: object
    uid: str
    sport: int
    port: int
    peer: str
    end: float


class PortBursts:
    def __init__(self):
        self.probes = defaultdict(list)
        self.uploads = defaultdict(list)
        self.overflow = set()
        self.count = 0

    def feed(self, row, e, record):
        if (row.kind != "conn" or e.source != "zeek" or e.timestamp is None
                or _scope(e.src_ip) != "private" or e.src_ip == e.dst_ip):
            return
        f = e.fields
        uid = f.get("uid", "")
        if (f.get("proto") != "tcp" or f.get("ip_proto","6") not in {"6","tcp"}
                or f.get("missed_bytes") != "0" or not uid or len(uid) > 96 or not _safe_uid(uid)):
            return
        state, history = f.get("conn_state"), record.get("history")
        if not isinstance(history,str) or len(history)>32 or not history.startswith("S"):
            return
        sport, port, sent, received, op, rp = (_integer(f.get(k,"")) for k in (
            "id.orig_p","id.resp_p","orig_bytes","resp_bytes","orig_pkts","resp_pkts"))
        if (not sport or not port or max(sport,port)>65535 or
                any(v is None or v < 0 for v in (sent,received,op,rp))):
            return
        origin = (zeek_sensor(e), e.src_ip)
        locality = _scope(e.dst_ip)
        end = e.timestamp
        if locality == "private":
            refused = (state in {"rej","rstr"} and "r" in history and
                       set(history) <= set("Shrat") and 1 <= rp <= 16)
            if not (sent == received == 0 and 1 <= op <= 4 and
                    (state == "s0" and history == "S" and rp == 0 or refused)):
                return
            key, buckets = (*origin,e.dst_ip,sport), self.probes
        elif locality == "external":
            if (state not in {"sf","s1","rsto","rstr"} or f.get("service","") not in {"","-"} or
                    sent < 262144 or not 0 < received <= sent/64 or
                    not (op >= 64 and rp >= 8 and "D" in history and "d" in history)):
                return
            try:
                duration = float(f.get("duration",""))
            except ValueError:
                return
            if not math.isfinite(duration) or not 20 <= duration <= 3600:
                return
            end += duration
            key, buckets = origin, self.uploads
        else:
            return
        if key in self.overflow:
            return
        if self.count >= MAX_CONNECTIONS or len(buckets.get(key, ())) >= MAX_PER_GROUP:
            # Incomplete buckets cannot corroborate an episode. Independent
            # completed peers still retain their original observations.
            if key in buckets:
                self.overflow.add(key)
            return
        buckets[key].append(Connection(row,uid,sport,port,e.dst_ip,end))
        self.count += 1

    def _overlap(self, origin, when):
        by_peer = defaultdict(list)
        if origin not in self.overflow:
            for flow in self.uploads.get(origin, ()):
                if flow.row.timestamp < when < flow.end:
                    by_peer[flow.peer,flow.port].append(flow)
        matches = [flows for flows in by_peer.values() if 2 <= len(flows) <= 12 and
                   len({f.sport for f in flows}) == len({f.uid for f in flows}) == len(flows)]
        return matches[0] if len(matches) == 1 else []

    def apply(self):
        for key, candidates in self.probes.items():
            if key in self.overflow or len(candidates)<4:
                continue
            ordered = sorted(candidates,key=lambda c:(c.row.timestamp,c.port))
            clusters = []
            start = None
            for c in ordered:
                if start is None or c.row.timestamp-start > 1:
                    start = c.row.timestamp
                clusters.append((start,c))
            for when, events in groupby(clusters,key=lambda item:item[0]):
                samples = [c for _,c in events]
                total = len(samples)
                if (total < 4 or len({c.port for c in samples}) != total
                        or len({c.uid for c in samples}) != total):
                    continue
                overlap = self._overlap(key[:2],when)
                elapsed = samples[-1].row.timestamp - when
                if total < 25 and not (overlap and elapsed <= .05):
                    continue
                group = ("internal-port-probe",*map(str,key),str(when))
                witnesses = tuple(c.row.ident for c in samples[:8])
                for c in samples[:8]:
                    row = c.row
                    row.review_group = row.review_group or group
                    row.review_note = (f"{total} distinct TCP service ports on the same internal peer were probed "
                                       f"from one source port within {elapsed:.3f}s. No application payload was observed.")
                    if overlap:
                        row.corroborated_signals.append(("TA0007",85,"internal-multiport-probes-during-concurrent-external-transfers"))
                    else:
                        row.review_role = row.review_role or "internal-port-probe"
                        row.review_signals.append(("",65,"internal-multiport-probes"))
                    row.witnesses = tuple(dict.fromkeys((*row.witnesses,*(i for i in witnesses if i != row.ident))))
                for flow in overlap:
                    if not flow.row.review_group:
                        flow.row.review_group = group
                        flow.row.review_role = "concurrent-network-transfer"
                        flow.row.review_note = ("An asymmetric external session overlaps the internal probes. "
                                                "The records do not identify its process, content or purpose.")

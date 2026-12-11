"""Attribute sustained, answered DNS data transfers to their original sensor records."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import ip_address
from math import log2
import re


LABEL = re.compile(r"[a-z0-9_/+*=-]{1,63}")
SUFFIX = re.compile(r"[a-z0-9_-]{1,63}")
ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
DNSMASQ = re.compile(
    r"^(?P<date>[A-Z][a-z]{2}\s+\d{1,2}) (?P<hour>\d\d):(?P<minute>\d\d):(?P<second>\d\d) "
    r"(?:(?P<host>[\w.-]+) )?dnsmasq\[(?P<pid>\d+)\]: "
    r"(?P<role>query\[(?:A|AAAA)\]|forwarded|reply) (?P<query>\S+) "
    r"(?P<verb>from|to|is) (?P<address>\S+)$"
)


@lru_cache(maxsize=2048)
def _ip(value):
    try:
        addr = ip_address(value)
        return str(addr) if not addr.is_multicast and not addr.is_unspecified else ""
    except ValueError:
        return ""


@lru_cache(maxsize=2048)
def _shape(query):
    if len(query) < 98 or len(query) > 1012 or not query.isascii():
        return None
    name = ESCAPE.sub(lambda m: chr(int(m[1], 16)), query).casefold().rstrip(".")
    if len(name) > 253:
        return None
    parts = name.split(".")
    if len(parts) < 4 or not all(LABEL.fullmatch(part) for part in parts):
        return None
    # Require multiple data-bearing labels in the same query. A single long
    # CDN name, rotating identifier, software version or digest is insufficient.
    start = None
    for i, part in enumerate(parts):
        if i < len(parts) - 2 and len(part) >= 16 and len(set(part)) >= 8:
            if start is None:
                start = i
            continue
        if start is not None:
            suffix = parts[i:]
            data = "".join(parts[start:i])
            if (i - start >= 2 and len(data) >= 96 and len(suffix) >= 2
                    and all(SUFFIX.fullmatch(s) for s in suffix) and suffix[-1] != "arpa"):
                counts = Counter(data)
                entropy = log2(len(data)) - sum(n * log2(n) for n in counts.values()) / len(data)
                if entropy >= 3.75:
                    return name, ".".join(suffix), tuple(parts[start:i])
        start = None
    return None


@dataclass(frozen=True, slots=True)
class DNSFact:
    sensor: tuple
    stamp: float
    role: str
    peer: str
    resolver: str
    query: str
    suffix: str
    chunk: tuple


def dns_transfer_fact(event, record):
    if event.source == "zeek" and event.path.endswith("/dns.json") and event.timestamp is not None:
        fields = event.fields
        kind = fields.get("qtype_name") or fields.get("qtype")
        if (kind not in {"a", "aaaa", "1", "28"} or fields.get("qclass", "1") != "1"
                or fields.get("rejected") in {"t", "true", "1"} or
                (fields.get("rcode_name") or fields.get("rcode")) not in {"noerror", "0"}):
            return None
        shape = _shape(fields.get("query", ""))
        if not shape:
            return None
        answers = record.get("answers")
        if isinstance(answers, str):
            answers = answers.split(",")
        if not isinstance(answers, list) or not any(isinstance(a, str) and _ip(a) for a in answers[:32]):
            return None
        client, resolver = _ip(event.src_ip), _ip(event.dst_ip)
        if client and resolver:
            return DNSFact((event.path,), event.timestamp, "answered", client, resolver, *shape)
        return None
    if (event.source not in {"text", "syslog"} or
            not (event.source == "syslog" or re.fullmatch(r"dnsmasq\.log(?:\.\d+)?", event.path.rsplit("/", 1)[-1]))):
        return None
    raw = record.get("raw_text")
    if not isinstance(raw, str) or len(raw) > 1600 or "dnsmasq[" not in raw:
        return None
    m = DNSMASQ.fullmatch(raw.rstrip())
    if not m or not (shape := _shape(m["query"])):
        return None
    role = "query" if m["role"].startswith("query") else m["role"]
    if {"query": "from", "forwarded": "to", "reply": "is"}[role] != m["verb"] or not (peer := _ip(m["address"])):
        return None
    h, minute, sec = int(m["hour"]), int(m["minute"]), int(m["second"])
    if h > 23 or minute > 59 or sec > 59:
        return None
    # RFC3164 has no year or offset. Only use wall-clock deltas on the same
    # file, named emitter, daemon instance and calendar day.
    sensor = (event.path, m["host"] or "", m["pid"], m["date"])
    return DNSFact(sensor, 3600 * h + 60 * minute + sec, role, peer, "", *shape)


def refine_dns_transfers(records):
    episodes = defaultdict(list)
    text_queries = defaultdict(list)
    for row, fact in records:
        if fact.role == "answered":
            episodes[fact.sensor, fact.peer, fact.resolver, fact.suffix].append((fact.stamp, fact.chunk, [row]))
        else:
            text_queries[fact.sensor, fact.query].append((fact.stamp, row, fact))
    for records_for_name in text_queries.values():
        # Floods of one repeated name have no reliable transaction boundaries.
        if len(records_for_name) > 128:
            continue
        ordered = sorted(records_for_name, key=lambda x: x[0])
        stamps = [x[0] for x in ordered]
        for stamp, row, query in ordered:
            if query.role != "query":
                continue
            candidates = ordered[bisect_left(stamps, stamp - 3):bisect_right(stamps, stamp + 3)]
            if sum(f.role == "query" for _, _, f in candidates) != 1:
                continue
            forwarded = [(r, f) for t, r, f in candidates if f.role == "forwarded" and t >= stamp]
            replies = [(r, f) for t, r, f in candidates if f.role == "reply" and t >= stamp]
            if len(forwarded) != 1 or len(replies) != 1 or forwarded[0][1].stamp > replies[0][1].stamp:
                continue
            group = (query.sensor, query.peer, forwarded[0][1].peer, query.suffix)
            episodes[group].append((stamp, query.chunk, [row, forwarded[0][0], replies[0][0]]))

    for batch in episodes.values():
        if len(batch) < 6:
            continue
        batch.sort(key=lambda x: x[0])
        first, second = Counter(), Counter()
        start = emitted = 0
        for end, (stamp, chunk, _) in enumerate(batch):
            first[chunk[0]] += 1
            second[chunk[1]] += 1
            while stamp - batch[start][0] > 240:
                old = batch[start][1]
                for counts, token in ((first, old[0]), (second, old[1])):
                    counts[token] -= 1
                    if not counts[token]:
                        del counts[token]
                start += 1
            if min(len(first), len(second)) < 6:
                continue
            if emitted == 0:
                sample = batch[start][2]
                peer = next(item[2][0] for item in batch[start + 1:end + 1] if item[1] != batch[start][1])
                for original in sample:
                    witnesses = [peer.ident, *(r.ident for r in sample if r is not original)]
                    original.witnesses = tuple(dict.fromkeys(witnesses))[:2]
            for j in range(max(start, emitted), end + 1):
                for original in batch[j][2]:
                    original.corroborated_signals.append(("TA0010", 86, "sustained-data-bearing-dns-queries"))
            emitted = end + 1

"""Tie one delivered SMTP envelope to the recipient's observed attachment execution and callback."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from ipaddress import ip_address
import re


HEADER = re.compile(
    r"^(?P<clock>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d))\s+"
    r"(?P<host>[\w.-]+)\s+postfix/(?P<prog>smtpd|qmgr|cleanup|lmtp)\[\d+\]:\s+(?P<msg>.*)$")
QUEUE = re.compile(r"([A-Za-z0-9]{5,25}): (.*)")
CLIENT = re.compile(r"client=[^\s\[\]]+\[([^\[\]]+)\](?::\d+)?(?:,.*)?$")
MID = re.compile(r"message-id=<([^\s<>]{1,245}@[^\s<>]{1,245})>$", re.I)
MAIL = r"([a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9.-]{1,190})"
SENDER = re.compile(r"from=<" + MAIL + r">, size=\d+, nrcpt=1 \(queue active\)$", re.I)
DELIVERY = re.compile(r"to=<" + MAIL + r">,.*\bdsn=2\.\d+\.\d+, status=sent \(2\d\d\b", re.I)
TARGET = re.compile(r"[a-z]:\\users\\([^\\]+)\\appdata\\local\\(.+)\\[^\\]+\.exe")
GUID = re.compile(r"\{?[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\}?")
REASON = "delivered-mail-recipient-attached-executable-calls-smtp-peer"


def _ip(value):
    try:
        ip = ip_address(value)
        if not (ip.is_multicast or ip.is_unspecified or ip.is_loopback):
            return str(ip)
    except ValueError:
        pass
    return ""


def _owner(path):
    m = TARGET.fullmatch(path)
    if not m or any(x in {"", ".", ".."} for x in path.split("\\")):
        return ""
    parts = m[2].split("\\")
    if "content.outlook" in parts or ("temp" in parts and
            any(re.search(r"(?:^|[._-])attachments?$", part) for part in parts)):
        return m[1]
    return ""


def _account(value):
    return value.rsplit("\\", 1)[-1].split("@", 1)[0]


@lru_cache(maxsize=16384)
def _local_epoch(clock, year):
    try:
        return datetime.strptime(str(year) + " " + clock, "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, OverflowError):
        return None


def _calibrate(queues, clients, year):
    """Estimate RFC3164 offset from distinct *other* SMTP peers with outbound Sysmon records."""
    local = defaultdict(set)
    for group in queues.values():
        for role, _, stamp, peer in group:
            if role == "client" and isinstance(stamp, str) and peer in clients:
                moment = _local_epoch(stamp, year)
                if moment is not None:
                    local[peer].add(moment)
    # The same destination must independently account for both client streams.
    by_server = defaultdict(list)
    for peer, stamps in local.items():
        if len(stamps) < 16 or len(clients[peer]) != 1:
            continue
        dest, utc = next(iter(clients[peer].items()))
        if len(utc) < 16 or len(utc) > 16384:
            continue
        ordered = sorted(stamps)
        if ordered[-1] - ordered[0] < 600:
            continue
        sample = [ordered[i * (len(ordered)-1) // 63] for i in range(64)] if len(ordered) > 64 else ordered
        utc = sorted(utc)
        scores = []
        for offset in range(-14*3600, 14*3600+1, 900):
            matches = sum(bisect_left(utc, t-offset-3) < bisect_right(utc, t-offset+3) for t in sample)
            scores.append((matches / len(sample), offset))
        scores.sort(reverse=True)
        if scores[0][0] >= .85 and scores[0][0] - scores[1][0] >= .15:
            by_server[dest].append(scores[0][1])
    votes = [v[0] for v in by_server.values() if len(v) >= 2 and len(set(v)) == 1]
    return votes[0] if len(votes) == 1 else None


class MailAttachmentCollector:
    def __init__(self):
        self.queues = defaultdict(dict)
        self.smtp = defaultdict(lambda: defaultdict(list))
        self.smtp_actors = defaultdict(lambda: defaultdict(list))
        self.created = defaultdict(list)
        self.launched = defaultdict(list)
        self.contacts = defaultdict(list)
        self.disabled = set()

    def feed(self, ident, event, record):
        if event.source == "windows":
            self._windows(event)
            return
        if event.source not in {"text", "syslog"}:
            return
        raw = record.get("raw_text")
        if not isinstance(raw, str) or " postfix/" not in raw or not (m := HEADER.fullmatch(raw[:3000])):
            return
        host, prog, msg = m["host"].casefold(), m["prog"], m["msg"]
        if host in self.disabled or not (q := QUEUE.fullmatch(msg)):
            return
        code, body = q.groups()
        if prog == "smtpd" and (value := CLIENT.fullmatch(body)):
            role, obj = "client", _ip(value[1])
        elif prog == "cleanup" and (value := MID.fullmatch(body)):
            role, obj = "message", value[1]
        elif prog == "qmgr" and (value := SENDER.fullmatch(body)):
            role, obj = "sender", value[1].casefold()
        elif prog == "lmtp" and (value := DELIVERY.match(body)):
            role, obj = "delivered", value[1].casefold()
        else:
            return
        if not obj:
            return
        stamp = m["clock"]
        if stamp[0].isdigit():
            try:
                stamp = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
            except ValueError:
                return
        queues = self.queues[host]
        if len(queues) >= 16000 and code not in queues:
            self.disabled.add(host)
            self.queues.pop(host)
            return
        group = queues.setdefault(code, [])
        if len(group) < 5:
            group.append((role, ident, stamp, obj))

    def _windows(self, e):
        if e.event_id not in {"1","3","11"} or e.timestamp is None or e.fields.get("provider") != "microsoft-windows-sysmon":
            return
        host = e.fields.get("computer", "")
        if not host or not GUID.fullmatch(e.process_guid) or not e.process_guid.strip("{}").replace("-", "").strip("0"):
            return
        key = (host, e.process_guid)
        if e.event_id == "3":
            if e.fields.get("initiated") != "true" or e.fields.get("protocol") != "tcp":
                return
            port = e.fields.get("destinationport")
            if port not in {"25","587","80","443"}:
                return
            if port in {"80","443"} and not _owner(e.image):
                return
            src, dst = _ip(e.src_ip), _ip(e.dst_ip)
            if not src or not dst or src == dst:
                return
            if port in {"25","587"}:
                stamps = self.smtp[src][dst]
                if len(stamps) <= 16384:
                    stamps.append(e.timestamp)
                    self.smtp_actors[(host,e.user,src)][dst].append(e.timestamp)
            elif e.fields.get("sourceport", "").isdecimal() and len(self.contacts[key]) <= 256:
                self.contacts[key].append((e.timestamp, e.image, e.user, src, dst, port, e.fields["sourceport"]))
        elif e.event_id == "11" and _owner(e.target):
            self.created[(host, e.process_guid, e.image, e.target)].append(e.timestamp)
        elif e.event_id == "1" and (owner := _owner(e.image)) and owner == _account(e.user) and GUID.fullmatch(e.parent_guid):
            self.launched[key].append((e.timestamp, owner, e.image, e.user, e.parent_guid, e.parent))

    def _endpoints(self):
        endpoints = []
        for (host, guid), starts in self.launched.items():
            if len(starts) != 1:
                continue
            when, owner, path, user, parent_guid, parent = starts[0]
            created = self.created.get((host,parent_guid,parent,path), ())
            if len([s for s in created if 0 <= when-s <= 120]) != 1:
                continue
            flows = defaultdict(list)
            for ts, img, actor, src, dst, port, sport in self.contacts.get((host,guid), ()):
                if img == path and actor == user and 0 <= ts-when <= 1200:
                    flows[src,dst,port].append((ts,sport))
            if len(flows) != 1:
                continue
            (src, dst, _), series = next(iter(flows.items()))
            if len({sport for _,sport in series}) < 2 or max(t for t,_ in series)-min(t for t,_ in series) < 30:
                continue
            endpoints.append((when, owner, user, src, dst, host))
        return endpoints

    def apply(self, rows):
        endpoints = self._endpoints()
        if not endpoints or not self.queues:
            return
        from .detection import Observation
        index = {r.ident:r for r in rows}
        matches = defaultdict(list)
        offsets = {}
        for host, queues in self.queues.items():
            inbound = defaultdict(list)
            outbound = defaultdict(list)
            for code, group in queues.items():
                parts = {role:(ident,ts,obj) for role,ident,ts,obj in group}
                if "client" not in parts:
                    continue
                peer = parts["client"][2]
                if "delivered" in parts:
                    inbound[peer].append((code, group, parts))
                if "sender" in parts and len(parts) == len(group):
                    outbound[(peer,parts["sender"][2])].append(parts["client"][1])
            for i, (when, owner, user, src, peer, computer) in enumerate(endpoints):
                if peer not in inbound:
                    continue
                year = datetime.fromtimestamp(when, timezone.utc).year
                offset_key = (host, year, peer)
                if offset_key not in offsets:
                    # Never derive an offset from the SMTP peer under investigation.
                    offsets[offset_key] = _calibrate(queues, {k:v for k,v in self.smtp.items() if k != peer}, year)
                offset = offsets[offset_key]
                def utc(t):
                    if not isinstance(t,str):
                        return t
                    local = _local_epoch(t,year)
                    return local-offset if offset is not None and local is not None else None
                for code, group, parts in inbound[peer]:
                    recipient = parts["delivered"][2]
                    if recipient.split("@")[0] != owner or ("@" in user and user != recipient):
                        continue
                    stamps = [utc(t) for _,_,t,_ in group]
                    if None in stamps or max(stamps)-min(stamps) > 30 or not -3 <= when-max(stamps) <= 120:
                        continue
                    # A Windows DOMAIN\\user can share its local name with another
                    # mailbox. Bind the full envelope address to that actual sender
                    # account and workstation through separate prior SMTP activity.
                    if user != recipient:
                        routes = self.smtp_actors.get((computer,user,src), {})
                        if len(routes) != 1:
                            continue
                        sessions = sorted(next(iter(routes.values())))
                        confirmations = [t for s in outbound.get((src,recipient), ())
                                         if (t := utc(s)) is not None and 5 < when-t <= 86400
                                         and bisect_left(sessions,t-3) < bisect_right(sessions,t+3)]
                        if len(confirmations) < 2 or max(confirmations)-min(confirmations) < 30:
                            continue
                    matches[i].append((host,code,group,parts))
        used = defaultdict(int)
        for options in matches.values():
            for host,code,_,_ in options:
                used[host,code] += 1
        for options in matches.values():
            if len(options) != 1:
                continue
            host,code,group,parts = options[0]
            if used[host,code] != 1 or len(group) != 4 or set(parts) != {"client","message","sender","delivered"}:
                continue
            for role, ident, ts, _ in group:
                if ident not in index:
                    index[ident] = Observation(ident, ts if isinstance(ts,float) else None, "syslog", host,
                        "mail", ("SMTP envelope", role), (), (), [], host_identity=host)
                    rows.append(index[ident])
                row = index[ident]
                row.review_only = False
                row.corroborated_signals.append(("TA0001" if role == "delivered" else "", 86, REASON))

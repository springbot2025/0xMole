"""Join native Windows Security audit operations and time-aligned browser URI records."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import ntpath
import re
from functools import lru_cache
from urllib.parse import urlsplit


SECURITY = "microsoft-windows-security-auditing"
ROOT = re.compile(r"([a-z]:|\\device\\harddiskvolume[1-9]\d*)\\(.+)")
PROFILE = re.compile(r"users\\([^\\]+)\\.+\.exe")
BROWSER = re.compile(r"program files(?: \(x86\))?\\(?:mozilla firefox\\(?:firefox|plugin-container)|"
                     r"google\\chrome\\application\\chrome|microsoft\\edge\\application\\msedge)\.exe")
URI = r"(https?://(?:\[[a-fA-F0-9:.]+\](?::[0-9]{1,5})?|[^/\s\[\]]+)/[^\s\[\]]+)"
FIREFOX_URI = re.compile(
    r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{1,6}) UTC - \[[^\]\r\n]{1,64}\]: "
    r"[VD]/nsHttp (?:uri=" + URI + r"|Preparing to write data into the cache "
    r"\[uri=" + URI + r"\]|HttpChannelParent RecvAsyncOpen \[this=[0-9a-f]+ uri=" + URI + r"\])")
FILENAME = re.compile(r"[\w.-]{1,160}\.exe", re.I)


def volume_path(value):
    match = ROOT.fullmatch(value)
    if not match or any(p in {"", ".", ".."} or p.endswith((" ", ".")) or
                        any(c in p for c in '<>:"|?*\r\n\0') for p in match[2].split("\\")):
        return "", ""
    return match[1], match[2]


def same_path(first, second):
    """Allow DOS versus NT only after host, PID lifetime and entire path suffix match."""
    a, left = volume_path(first)
    b, right = volume_path(second)
    return bool(left and left == right and (a == b or a.startswith("\\") != b.startswith("\\")))


def _partition(event):
    parts = event.path.split("/")
    return parts[1] if len(parts) > 2 and parts[0] == "data" and parts[1] not in {"", ".", ".."} else ""


def _pid(text):
    if not re.fullmatch(r"(?:[0-9]{1,10}|0x[0-9a-f]{1,8})", text):
        return ""
    value = int(text, 16 if text.startswith("0x") else 10)
    return str(value) if 0 < value <= 0xffffffff else ""


@lru_cache(maxsize=4096)
def _ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return ""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return "" if ip.is_multicast or ip.is_unspecified or "%" in value else str(ip)


@lru_cache(maxsize=4096)
def _routed(value):
    address = ipaddress.ip_address(value)
    return not (address.is_loopback or address.is_link_local)


def _port(text):
    return int(text) if re.fullmatch("[0-9]{1,5}", text) and 0 < int(text) <= 65535 else 0


@dataclass(frozen=True, slots=True)
class Permit:
    host: str
    partition: str
    stamp: float
    pid: str
    application: str
    direction: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    protocol: str


def wfp_permit(event):
    """WFP Source is local (including the inbound listening port) in this native event.

    A permit records an authorization at the filtering layer, without application success.
    Windows paths retain their original volume; no NT-to-drive mapping is guessed.
    """
    f = event.fields
    if (event.source != "windows" or event.event_id != "5156" or event.timestamp is None or
            f.get("provider") != SECURITY or f.get("channel") != "security"):
        return None
    get = lambda key: f.get(key, "")
    host, pid = get("computer").rstrip("."), _pid(get("processid"))
    application = get("application")
    direction = {"%%14592":"inbound", "%%14593":"outbound", "inbound":"inbound", "outbound":"outbound"}.get(get("direction"))
    proto = {"6":"tcp", "17":"udp", "tcp":"tcp", "udp":"udp"}.get(get("protocol"))
    local, remote = _ip(get("sourceaddress")), _ip(get("destaddress"))
    local_port, remote_port = _port(get("sourceport")), _port(get("destport"))
    if not all((host, pid, volume_path(application)[1], direction, proto, local, remote, local_port, remote_port)):
        return None
    return Permit(host, _partition(event), event.timestamp, pid, application, direction,
                  local, local_port, remote, remote_port, proto)


@dataclass(frozen=True, slots=True)
class Item:
    ident: str
    host: str
    stamp: float
    role: str
    path: str
    pid: str = ""
    parent: str = ""
    actor: tuple = ()


def firefox_endpoint(event, raw):
    if event.source != "text" or not isinstance(raw,str) or len(raw) > 4096 or "/nsHttp " not in raw or not _partition(event):
        return None
    match = FIREFOX_URI.fullmatch(raw.strip())
    if not match:
        return None
    try:
        uri = urlsplit(next(v for v in match.groups()[1:] if v))
        stamp = datetime.strptime(match[1], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()
        address = _ip(uri.hostname or "")
        port = uri.port if uri.port is not None else (443 if uri.scheme == "https" else 80)
    except ValueError:
        return None
    name = uri.path.rsplit("/",1)[-1]
    if (uri.username is not None or not address or not port or not FILENAME.fullmatch(name)
            or any(c in uri.path for c in "\\%") or any(v in {".",".."} for v in uri.path.split("/"))):
        return None
    return _partition(event), stamp, address, port, name.casefold()


class BrowserDelivery:
    def __init__(self):
        self.hosts = defaultdict(set)
        self.writes = defaultdict(list)
        self.starts = []
        self.lives = defaultdict(list)
        self.permits = []
        self.urls = []
        self.size = 0

    def feed(self, ident, e, record):
        if self.size > 65536:
            return
        if e.source == "text":
            if url := firefox_endpoint(e, record.get("raw_text", "")):
                self.urls.append((ident, *url))
                self.size += 1
            return
        f = e.fields
        if (e.source != "windows" or e.event_id not in {"4663","4688","4689","5156"} or
                e.timestamp is None or f.get("provider") != SECURITY or f.get("channel") != "security"):
            return
        host, partition = f.get("computer","").rstrip("."), _partition(e)
        if not host:
            return
        if partition and len(self.hosts[partition]) < 2:
            self.hosts[partition].add(host)
        if e.event_id == "5156":
            p = wfp_permit(e)
            if (not p or p.protocol != "tcp" or p.local_ip == p.remote_ip or
                    not _routed(p.local_ip) or not _routed(p.remote_ip)):
                return
            tail = volume_path(p.application)[1]
            if p.direction == "outbound" and not (PROFILE.fullmatch(tail) or BROWSER.fullmatch(tail)):
                return
            self.permits.append((ident,p))
        elif e.event_id == "4663":
            path = f.get("objectname", "")
            tail = volume_path(path)[1]
            if f.get("objecttype") != "file" or not PROFILE.fullmatch(tail):
                return
            try:
                mask = int(f.get("accessmask",""), 0)
            except ValueError:
                return
            if not mask & (2 | 4 | 0x10000):
                return
            writer = f.get("processname", "")
            writer_pid = _pid(f.get("processid", ""))
            browser = BROWSER.fullmatch(volume_path(writer)[1])
            # Record other writes/deletions too, to avoid crediting an overwritten file.
            role = "browser-write" if (browser and writer_pid and mask & 2 and not mask & 0x10000 and
                (not f.get("accesslist") or any(x in f["accesslist"] for x in ("writedata","%%4417")))) else "change"
            actor = (f.get("subjectdomainname",""),f.get("subjectusername",""),f.get("subjectlogonid",""))
            self.writes[host,path].append(Item(ident,host,e.timestamp,role,path,writer_pid,writer,actor))
        else:
            creation = e.event_id == "4688"
            pid = _pid(f.get("newprocessid" if creation else "processid",""))
            path = f.get("newprocessname" if creation else "processname","")
            if not pid:
                return
            actor = (f.get("subjectdomainname",""),f.get("subjectusername",""),f.get("subjectlogonid",""))
            item = Item(ident, host, e.timestamp, "start" if creation else "exit", path, pid,
                        _pid(f.get("processid","")) if creation else "", actor)
            self.lives[host,pid].append(item)
            if creation and PROFILE.fullmatch(volume_path(path)[1]) and all(actor[1:]):
                self.starts.append(item)
        self.size += 1

    def bursts(self):
        connections = defaultdict(list)
        for ident, permit in self.permits:
            if permit.direction == "outbound" and PROFILE.fullmatch(volume_path(permit.application)[1]):
                connections[permit.host,permit.pid].append((ident,permit))
        output = []
        for start in self.starts:
            lifetime = self.lives[start.host,start.pid]
            if sum(x.stamp == start.stamp for x in lifetime) != 1:
                continue
            end = min((x.stamp for x in lifetime if x.stamp > start.stamp), default=float("inf"))
            peers = defaultdict(list)
            volumes = set()
            for ident,p in connections.get((start.host,start.pid), ()):
                if not (start.stamp <= p.stamp < end and p.stamp-start.stamp <= 80 and
                        same_path(start.path,p.application)):
                    continue
                if p.application.startswith("\\"):
                    volumes.add(volume_path(p.application)[0])
                peers[p.local_ip,p.remote_ip,p.remote_port].append((ident,p))
            if len(volumes) > 1:
                continue
            for remote, items in peers.items():
                samples = {}
                for ident,p in sorted(items, key=lambda pair:(pair[1].stamp,pair[1].local_port,pair[0])):
                    samples.setdefault(p.local_port,(ident,p))
                if len(samples) >= 3:
                    output.append((start,remote,list(samples.values())[:3]))
        return output

    def source_write(self, start):
        versions = [w for w in self.writes.get((start.host,start.path),()) if
                    0 <= start.stamp-w.stamp <= 300]
        if not versions:
            return None
        latest = max(w.stamp for w in versions)
        last = [w for w in versions if w.stamp == latest]
        if len(last) != 1 or last[0].role != "browser-write" or last[0].actor != start.actor:
            return None
        return last[0]

    def parent_start(self, start):
        if start.pid == start.parent:
            return None
        entries = self.lives.get((start.host,start.parent), ())
        prior = [e for e in entries if e.stamp <= start.stamp]
        if not prior:
            return None
        stamp = max(e.stamp for e in prior)
        matches = [e for e in prior if e.stamp == stamp]
        if (len(matches) == 1 and start.stamp-stamp <= 5 and matches[0].role == "start"
                and matches[0].actor == start.actor and matches[0].path == start.path):
            return matches[0]
        return None

    def transfers(self):
        inbound, clients = defaultdict(list), defaultdict(list)
        for ident,p in self.permits:
            if p.direction == "inbound":
                inbound[p.local_ip,p.local_port,p.remote_ip,p.remote_port].append((ident,p))
            elif BROWSER.fullmatch(volume_path(p.application)[1]) and p.application.endswith("\\firefox.exe"):
                clients[p.host,p.remote_ip,p.remote_port].append((ident,p))
        matches = defaultdict(list)
        for ident,partition,stamp,address,port,name in self.urls:
            hosts = self.hosts.get(partition, ())
            if len(hosts) != 1:
                continue
            host = next(iter(hosts))
            for cid,c in clients.get((host,address,port), ()):
                if c.partition != partition or abs(c.stamp-stamp) > 2:
                    continue
                conn = (c.remote_ip,c.remote_port,c.local_ip,c.local_port)
                peers = [(sid,s) for sid,s in inbound.get(conn,()) if s.host != host and
                         abs(s.stamp-c.stamp) <= 2 and abs(s.stamp-stamp) <= 2]
                if len(peers) != 1:
                    continue
                sid,s = peers[0]
                proof = ((ident,Item(ident,host,stamp,"uri",name)), (cid,c),(sid,s))
                rank = max(abs(c.stamp-stamp), abs(s.stamp-stamp))
                matches[host,s.host,address,c.local_ip,name].append((rank,stamp,conn,proof))
        return matches

    def apply(self, rows, observation):
        if self.size > 65536 or not self.writes or not self.starts or not self.permits:
            return
        by_id = {row.ident:row for row in rows}
        def mark(item, tactic, subject, evidence):
            ident, fact = item
            path = fact.application if isinstance(fact,Permit) else fact.path
            role = ("connection" if isinstance(fact,Permit) else
                    {"start":"process", "uri":"browser"}.get(fact.role,"file"))
            if ident not in by_id:
                row = observation(ident,fact.stamp,"text" if role == "browser" else "windows",
                                  fact.host,role,(path,subject),(),(),[])
                by_id[ident] = row
                rows.append(row)
            row = by_id[ident]
            signal = (tactic,88,subject)
            if signal not in row.corroborated_signals:
                row.corroborated_signals.append(signal)
            row.witnesses = tuple(dict.fromkeys((*row.witnesses, *(i for i in evidence if i != ident))))
            row.review_activity = (path,subject)

        bursts = self.bursts()
        matches = self.transfers()
        by_endpoint = defaultdict(list)
        for target, peer, contacts in bursts:
            by_endpoint[ntpath.basename(target.path),peer[1],peer[2]].append((target,peer,contacts))
        for source, src_peer, callbacks in bursts:
            write = self.source_write(source)
            if not write:
                continue
            src_ip, destination, port = src_peer
            src = [(write.ident,write),(source.ident,source)]
            parent = self.parent_start(source)
            if parent:
                src.append((parent.ident,parent))
            tail = volume_path(source.path)[1]
            # A plugin directly placing an executable in the profile root is a
            # narrower one-host case than ordinary downloaded installers.
            unusual = write.parent.endswith("\\plugin-container.exe") and tail.count("\\") == 2
            if unusual:
                mark(src[0],"","Browser plugin wrote the subsequently started profile executable",
                     [p[0] for p in src + callbacks])
                for start in src[1:]:
                    mark(start,"TA0002","Observed process creation after the browser file write",
                         [p[0] for p in src + callbacks])
            candidates = by_endpoint[ntpath.basename(source.path),destination,port]
            if len(candidates) > 64:
                continue
            for target, dst_peer, following in candidates:
                dst_ip, target_remote, target_port = dst_peer
                if (target.host == source.host or target_remote != destination or target_port != port or
                        len({src_ip,dst_ip,destination}) != 3 or
                        not 0 < target.stamp-source.stamp <= 900 or
                        ntpath.basename(target.path) != ntpath.basename(source.path)):
                    continue
                choices = [entry for entry in matches.get((target.host,source.host,src_ip,dst_ip,
                           ntpath.basename(target.path)), ()) if callbacks[0][1].stamp <= entry[1] <= target.stamp
                           and target.stamp-entry[1] <= 180]
                if not choices:
                    continue
                rank = min(choice[0] for choice in choices)
                best = [v for v in choices if v[0] == rank]
                if len({(v[2],v[3][1][0],v[3][2][0]) for v in best}) != 1:
                    continue
                transfer = sorted(best,key=lambda v:(v[1],v[3][0][0]))[0][3]
                starts = list(src[1:]) + [(target.ident,target)]
                if parent := self.parent_start(target):
                    starts.append((parent.ident,parent))
                ids = [x[0] for x in [src[0],*starts,*transfer,*callbacks,*following]]
                mark(src[0],"","Browser wrote the executable later observed on the source host",ids)
                for launch in starts:
                    mark(launch,"TA0002","Local process creation in the two-host executable sequence",ids)
                for transport in transfer:
                    mark(transport,"TA0008","Browser URI and matching allowed TCP connection at both hosts",ids)
                for contact in callbacks + following:
                    mark(contact,"TA0011","Repeated permitted contacts to the same third endpoint from both launched programs",ids)
                    by_id[contact[0]].review_note = "WFP permitted these connections. Command exchange and application success are unknown."
                for transport in transfer:
                    by_id[transport[0]].review_note = "The browser recorded a URI and both hosts allowed the matching TCP flow. Transferred bytes and file hashes are unavailable."

"""Corroborate secret replication rights with the requesting workstation process and DC socket."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
import ipaddress
import re


SECURITY = "microsoft-windows-security-auditing"
SYSMON = "microsoft-windows-sysmon"
DOMAIN_CLASS = "19195a5b-6da0-11d0-afd3-00c04fd930c9"
CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
SECRET_CHANGES = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SID = re.compile(r"s-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}")
ACCOUNT = re.compile(r"[a-z0-9_.-]{1,64}")
SHELL = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\windowspowershell\\v1\.0\\powershell\.exe")
USER_PROGRAM = re.compile(r"[a-z]:\\users\\[^\\]+\\(?:desktop|downloads|appdata\\local\\temp)\\[^\\\r\n]+\.exe")
SERVER_PROCESS = re.compile(r"(?:[a-z]:|\\device\\harddiskvolume[0-9]+)\\windows\\system32\\lsass\.exe")
REASON = "domain-secret-replication-via-workstation-process"


def _success(fields):
    raw = fields.get("keywords", "")
    if not re.fullmatch(r"0x[0-9a-f]{1,16}|-?[0-9]{1,20}", raw):
        return False
    mask = int(raw, 16 if raw.startswith("0x") else 10)
    return -(1 << 63) <= mask < (1 << 64) and mask & (3 << 52) == (2 << 52)


def _endpoint(ip, port):
    if not port.isascii() or not port.isdecimal() or len(port) > 5 or not 1 <= int(port) <= 65535:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_link_local:
        return None
    return str(addr), int(port)


def _guid(value):
    plain = value.removeprefix("%").removeprefix("{").removesuffix("}")
    if value in {plain, "{"+plain+"}", "%{"+plain+"}"} and GUID.fullmatch(plain) and any(c not in "0-" for c in plain):
        return plain
    return ""


def _user(fields, prefix):
    sid = fields.get(prefix+"usersid", "")
    name = fields.get(prefix+"username", "")
    domain = fields.get(prefix+"domainname", "")
    luid = fields.get(prefix+"logonid", "")
    if (not SID.fullmatch(sid) or not ACCOUNT.fullmatch(name) or not ACCOUNT.fullmatch(domain)
            or not re.fullmatch(r"0x[0-9a-f]{1,16}", luid) or int(luid, 16) <= 0x3ff):
        return None
    return sid, name, int(luid, 16)


@dataclass(slots=True)
class Audit:
    ident: str
    stamp: float
    host: str
    short: str
    rights: frozenset
    domain: str
    actor: str


class ReplicationCollector:
    def __init__(self):
        self.access = defaultdict(list)
        self.sessions = defaultdict(list)
        self.inbound = defaultdict(list)
        self.outbound = defaultdict(list)
        self.mapper = defaultdict(list)

    def feed(self, ident, e):
        if e.source != "windows" or e.event_id not in {"3","4624","4662","5156"} or e.timestamp is None:
            return
        f = e.fields
        host = f.get("computer", "").rstrip(".")
        if not host:
            return
        if e.event_id == "3":
            if (f.get("provider") != SYSMON or f.get("channel") != SYSMON+"/operational"
                    or f.get("initiated") not in {"true","1"} or f.get("protocol") != "tcp"):
                return
            image = f.get("image","")
            if not (SHELL.fullmatch(image) or USER_PROGRAM.fullmatch(image)):
                return
            actor = f.get("user","")
            name_domain = actor.split("\\")
            guid = _guid(f.get("processguid",""))
            if len(name_domain)!=2 or not all(ACCOUNT.fullmatch(n) for n in name_domain) or not guid:
                return
            src = _endpoint(f.get("sourceip",""), f.get("sourceport",""))
            dst = _endpoint(f.get("destinationip",""), f.get("destinationport",""))
            if not src or not dst or src[0] == dst[0]:
                return
            process = host, guid, actor, image, src[0], dst[0]
            if dst[1] == 135:
                self._put(self.mapper,process,(e.timestamp,src[1]))
            elif dst[1] >= 49152:
                self._put(self.outbound,src,(e.timestamp,dst,process))
            return
        if f.get("provider") != SECURITY or f.get("channel") != "security" or not _success(f):
            return
        if e.event_id == "5156":
            if (f.get("direction") not in {"%%14592","inbound"} or f.get("protocol") != "6"
                    or not SERVER_PROCESS.fullmatch(f.get("application",""))):
                return
            src = _endpoint(f.get("sourceaddress",""), f.get("sourceport",""))
            dst = _endpoint(f.get("destaddress",""), f.get("destport",""))
            if src and dst and src[0]!=dst[0] and dst[1]>=49152:
                self._put(self.inbound,(host,src,dst),e.timestamp)
            return
        if e.event_id == "4624":
            if f.get("logontype")!="3" or f.get("authenticationpackagename") not in {"kerberos","ntlm","negotiate"}:
                return
            user = _user(f,"target")
            src = _endpoint(f.get("ipaddress",""), f.get("ipport",""))
            if user and src:
                self._put(self.sessions,(host,user[2]),(e.timestamp,src,f["targetdomainname"],user))
            return
        user = _user(f,"subject")
        if (not user or f.get("objectserver")!="ds" or f.get("accessmask") not in {"0x100","256"}
                or _guid(f.get("objecttype",""))!=DOMAIN_CLASS and f.get("objecttype")!="domaindns"):
            return
        obj = _guid(f.get("objectname",""))
        if not obj:
            return
        tokens = f.get("properties","").split()
        if not tokens or any(t!="%%7688" and not _guid(t) for t in tokens):
            return
        rights = frozenset(_guid(t) for t in tokens) & {CHANGES,SECRET_CHANGES}
        if rights:
            self._put(self.access,(host,user,obj),Audit(ident,e.timestamp,host,e.host,rights,f["subjectdomainname"],user[1]))

    @staticmethod
    def _put(index,key,item):
        # Exceeding either bound makes evidence incomplete; never evict an old
        # binding and reuse its identity for another actor.
        if key not in index and len(index)>=65536:
            return
        if len(index[key])<129:
            index[key].append(item)

    @staticmethod
    def _bounded(index,key):
        values=index.get(key,())
        return values if len(values)<=128 else ()

    def _client(self, host, user, domain, when):
        sessions=[s for s in self._bounded(self.sessions,(host,user[2])) if 0<=when-s[0]<=60]
        if len(sessions)!=1:
            return False
        ts,src,dom,principal=sessions[0]
        if principal!=user or dom.split(".")[0]!=domain.split(".")[0]:
            return False
        matching=set()
        for stamp,dst,process in self._bounded(self.outbound,src):
            client_host,guid,actor,_,_,_=process
            principal,username=actor.split("\\")
            if (client_host==host or principal!=domain.split(".")[0] or username!=user[1] or abs(stamp-ts)>15
                    or not any(abs(x-ts)<=15 for x in self._bounded(self.inbound,(host,src,dst)))):
                continue
            if any(0<=stamp-t<=10 and origin_port!=src[1] for t,origin_port in self._bounded(self.mapper,process)):
                matching.add((client_host,guid,dst))
        return len(matching)==1

    def apply(self,rows):
        from .detection import Observation
        if not (self.access and self.inbound and self.mapper and self.sessions and self.outbound):
            return
        index={r.ident:r for r in rows}
        for (host,user,obj),audits in self.access.items():
            if len(audits)>128:
                continue
            audits.sort(key=lambda a:a.stamp)
            stamps=[a.stamp for a in audits]
            for a in audits:
                group=audits[bisect_left(stamps,a.stamp-10):bisect_right(stamps,a.stamp+10)]
                if (not any(CHANGES in b.rights for b in group) or not any(SECRET_CHANGES in b.rights for b in group)
                        or not all(b.domain==a.domain for b in group) or not self._client(host,user,a.domain,a.stamp)):
                    continue
                if a.ident not in index:
                    index[a.ident]=Observation(a.ident,a.stamp,"windows",a.short,"audit",
                                              (a.actor,obj),(),(),[],host_identity=host)
                    rows.append(index[a.ident])
                row=index[a.ident]
                row.corroborated_signals.append(("TA0006",91 if SECRET_CHANGES in a.rights else 88,REASON))
                row.review_only=False

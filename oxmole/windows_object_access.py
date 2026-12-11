"""Correlate native Security object audit records without requiring a Sysmon sensor."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
import re

from .windows_browser_delivery import SECURITY, _pid, volume_path


USER_SID = re.compile(r"s-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}")
SCRIPT = re.compile(r"windows\\(?:system32|syswow64)\\(?:cscript|wscript|rundll32|mshta|"
                    r"windowspowershell\\v1\.0\\powershell)\.exe")
HOME_EXE = re.compile(r"users\\([^\\]+)\\(?:[^\\]+\\)*[^\\]+\.exe")
BROWSER_STORE = re.compile(
    r"users\\(?P<user>[^\\]+)\\appdata\\(?:"
    r"roaming\\mozilla\\firefox\\profiles\\(?P<ff_profile>[^\\]+)\\(?P<ff>key[34]\.db|logins\.json)|"
    r"roaming\\opera software\\(?P<opera>opera (?:stable|gx stable))\\login data|"
    r"local\\(?P<chrom>google\\chrome|microsoft\\edge|bravesoftware\\brave-browser)\\user data\\"
    r"(?:default|profile [1-9][0-9]*)\\login data)")


def integer(value, bits=32):
    if not re.fullmatch(r"(?:0x[0-9a-f]{1,16}|[0-9]{1,20})",value):
        return 0
    result = int(value, 16 if value.startswith("0x") else 10)
    return result if 0 < result < 1 << bits else 0


@dataclass(frozen=True, slots=True)
class Fact:
    ident: str
    host: str
    stamp: float
    seq: int
    pid: str
    logon: int
    sid: str
    image: str
    handle: int
    target: str
    role: str
    family: str = ""
    profile: str = ""

    @property
    def point(self):
        return self.stamp,self.seq

    @property
    def actor(self):
        return self.host,self.pid,self.logon,self.sid,self.image


class SecurityObjectAccess:
    def __init__(self):
        self.handles = defaultdict(list)
        self.lives = defaultdict(list)
        self.reads = []
        self.stores = defaultdict(list)
        self.count = 0

    def feed(self, ident, event):
        code,f = event.event_id,event.fields
        if (event.source != "windows" or code not in {"4656","4658","4663","4688","4689"} or
                event.timestamp is None or f.get("provider") != SECURITY or f.get("channel") != "security"
                or self.count > 131072):
            return
        get = lambda k: f.get(k,"")
        host = get("computer").rstrip(".")
        pid = _pid(get("newprocessid" if code == "4688" else "processid"))
        seq = integer(get("eventrecordid"),64)
        if not host or not pid:
            return
        if code in {"4688","4689"}:
            self.lives[host,pid].append((event.timestamp,seq))
            self.count += 1
            return
        sid,logon,handle = get("subjectusersid"),integer(get("subjectlogonid"),64),integer(get("handleid"),64)
        if not USER_SID.fullmatch(sid) or get("subjectusername").endswith("$") or not logon or not handle:
            return
        key = host,pid,logon,sid,handle
        image,target,kind = get("processname"),get("objectname"),get("objecttype")
        if code == "4658":
            self.handles[key].append(((event.timestamp,seq),None))
            self.count += 1
            return
        rights = integer(get("accessmask"))
        if not rights or not volume_path(image)[1]:
            return
        lsass = kind == "process" and volume_path(target)[1] == r"windows\system32\lsass.exe"
        failed = integer(get("systemkeywords"),64) & (1 << 52)
        if code == "4656":
            request = None
            if lsass and rights & 0x10 and not failed:
                request = Fact(ident,host,event.timestamp,seq,pid,logon,sid,image,handle,target,"request")
            self.handles[key].append(((event.timestamp,seq),request))
        elif lsass and rights & 0x10 and not failed:
            self.reads.append(Fact(ident,host,event.timestamp,seq,pid,logon,sid,image,handle,target,"memory"))
        elif kind == "file" and rights & 1 and not failed:
            if not (store := BROWSER_STORE.fullmatch(volume_path(target)[1])):
                return
            exe = HOME_EXE.fullmatch(volume_path(image)[1])
            if not exe or exe[1] == store["user"]:
                return
            family = "firefox" if store["ff"] else "opera" if store["opera"] else store["chrom"]
            fact = Fact(ident,host,event.timestamp,seq,pid,logon,sid,image,handle,target,"vault",family,store["user"])
            self.stores[fact.actor,fact.profile].append(fact)
        else:
            return
        self.count += 1

    def apply(self, rows, observation, review_context):
        if self.count > 131072 or not (self.reads or self.stores):
            return
        by_id = {r.ident:r for r in rows}
        for times in self.lives.values():
            times.sort()
        for items in self.handles.values():
            items.sort(key=lambda x:x[0])

        def attach(fact, confidence, text, support=()):
            direct = confidence >= 80
            row = by_id.get(fact.ident)
            if row is None:
                row = observation(fact.ident,fact.stamp,"windows",fact.host,
                                  "file" if fact.role == "vault" else "process_access",
                                  (fact.image,fact.target),(),(),[])
                rows.append(row)
                by_id[fact.ident] = row
            row.review_activity = (fact.image,text+" | "+fact.target)
            row.witnesses = tuple(dict.fromkeys((*row.witnesses,*(f.ident for f in support if f != fact))))
            if direct:
                row.corroborated_signals.append(("TA0006",confidence,text))
            else:
                row.review_signals.append(("TA0006",confidence,text))
                row.review_role = "security-object-access"
                row.review_group = ("native-object",*fact.actor,fact.role)
                row.review_note = "Windows recorded an access operation. A file containing credentials or an extraction result is not present."

        def crossed_lifetime(left,right):
            times = self.lives.get((left.host,left.pid),())
            return bisect_right(times,right.point) != bisect_right(times,left.point)

        for read in self.reads:
            key = read.host,read.pid,read.logon,read.sid,read.handle
            entries = self.handles.get(key,())
            i = bisect_left(entries,read.point,key=lambda pair:pair[0])-1
            request = entries[i][1] if i >= 0 else None
            same_unknown = (i+1<len(entries) and entries[i+1][0] == read.point)
            if (request and not same_unknown and
                    (request.stamp < read.stamp or bool(request.seq and read.seq)) and
                    not (i and entries[i-1][0]==entries[i][0]) and
                    request.image == read.image and request.target == read.target and
                    read.stamp-request.stamp <= 10 and not crossed_lifetime(request,read)):
                if SCRIPT.fullmatch(volume_path(read.image)[1]):
                    attach(request,85,"Security 4656 recorded the scripting process requesting the LSASS handle",(read,))
                    attach(read,89,"Security 4663 recorded PROCESS_VM_READ on that LSASS handle",(request,))
                    continue
            if review_context:
                tail = volume_path(read.image)[1]
                if SCRIPT.fullmatch(tail) or tail == r"windows\system32\taskmgr.exe" or HOME_EXE.fullmatch(tail):
                    attach(read,67,"Security 4663 recorded a non-service process using PROCESS_VM_READ on LSASS")

        for group in self.stores.values():
            group.sort(key=lambda fact:fact.point)
            left=0
            emitted=set()
            for i, current in enumerate(group):
                while current.stamp-group[left].stamp > 300 or (left < i and crossed_lifetime(group[left],current)):
                    left += 1
                # A repeated read of one database cannot increase the number of independent stores.
                if i-left>=128:
                    continue
                window=group[left:i+1]
                distinct={f.target:f for f in reversed(window)}
                if len(distinct)<3 or len({f.family for f in distinct.values()})<2:
                    continue
                for record in distinct.values():
                    if record.ident not in emitted:
                        attach(record,88,"Security 4663 recorded one external-profile executable reading credential stores across browsers",
                               list(distinct.values())[:8])
                        emitted.add(record.ident)

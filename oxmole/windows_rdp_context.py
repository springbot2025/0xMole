"""Corroborate an inbound RDP logon, privileged service install and outbound RDP request."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
import re

from .windows_directory_replication import ACCOUNT, SECURITY, SID, _guid, _success


MANAGER = "microsoft-windows-terminalservices-remoteconnectionmanager"
CLIENT = "microsoft-windows-terminalservices-clientactivexcore"
CLIENT_CHANNEL = "microsoft-windows-terminalservices-rdpclient/operational"
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
HOSTNAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
SERVICE_IMAGE = re.compile(r'(?:"[a-z]:\\[^"<>|?*\r\n]+\.exe"|[a-z]:\\[^\s"<>|?*]+\.exe)')
REASONS = {
    "auth": ("TA0001", "external-rdp-authenticated-before-privileged-service"),
    "login": ("TA0001", "external-remoteinteractive-logon-before-privileged-service"),
    "service": ("TA0003", "same-principal-autostart-system-service-install"),
    "client": ("TA0008", "same-principal-internal-rdp-connection-request"),
}


def _address(raw):
    try:
        if "%" in raw:
            return None
        addr = ip_address(raw)
    except ValueError:
        return None
    return getattr(addr, "ipv4_mapped", None) or addr


def _luid(value):
    return int(value, 16) if re.fullmatch(r"0x[0-9a-f]{1,16}", value) else 0


@dataclass(slots=True)
class Record:
    ident: str
    when: float
    host: str
    channel: str
    native_id: str
    values: tuple


class RdpContext:
    def __init__(self):
        self.groups = defaultdict(list)
        self.overflow = set()
        self.count = 0

    def feed(self, ident, event):
        if event.source != "windows" or event.timestamp is None or event.event_id not in {
                "1149", "4624", "4634", "4647", "7045", "1024", "1102"}:
            return
        f = event.fields
        host = f.get("computer", "").rstrip(".")
        rid = f.get("eventrecordid", "")
        if not HOSTNAME.fullmatch(host) or not re.fullmatch(r"[1-9][0-9]{0,19}", rid):
            return
        provider, channel, eid = f.get("provider"), f.get("channel"), event.event_id
        sid = f.get("systemuserid", "")
        if provider == MANAGER and channel == MANAGER + "/operational" and eid == "1149":
            name = f.get("param1", "")
            addr = _address(f.get("param3", ""))
            if not ACCOUNT.fullmatch(name) or not addr or not addr.is_global or addr.is_multicast:
                return
            key = ("auth", host, name, addr)
            values = (f.get("param2", "").strip(),)
        elif provider == SECURITY and channel == "security" and eid in {"4624", "4634", "4647"}:
            prefix = "subject" if eid == "4647" and not f.get("targetusersid") else "target"
            sid = f.get(prefix + "usersid", "")
            luid = _luid(f.get(prefix + "logonid", ""))
            if (not SID.fullmatch(sid) or not sid.endswith("-500") or luid <= 0x3ff
                    or not f.get("systemkeywords") or not _success(f)):
                return
            if eid == "4624":
                if f.get("logontype") not in {"2", "10", "11"}:
                    return
                key = ("login", host, sid)
                values = (f.get("targetusername", ""), f.get("targetdomainname", ""),
                          _address(f.get("ipaddress", "")), luid, f["logontype"])
            else:
                key, values = ("end", host, sid, luid), ()
        elif provider == "service control manager" and channel == "system" and eid == "7045":
            if not SID.fullmatch(sid) or not sid.endswith("-500"):
                return
            image = f.get("imagepath", "")
            qualified = (f.get("starttype") in {"auto start", "automatic", "2"}
                         and f.get("accountname") in {"localsystem", "nt authority\\system"}
                         and f.get("servicetype") in {"user mode service", "own process", "0x10"}
                         and SERVICE_IMAGE.fullmatch(image) and ".." not in image.split("\\")
                         and bool(f.get("servicename")))
            key, values = ("service", host, sid), (bool(qualified),)
        elif provider == CLIENT and channel == CLIENT_CHANNEL and eid in {"1024", "1102"}:
            activity = _guid(f.get("systemactivityid", ""))
            pid = f.get("executionprocessid", "")
            if not (SID.fullmatch(sid) and sid.endswith("-500") and activity and
                    re.fullmatch(r"[1-9][0-9]{0,9}", pid) and 4 < int(pid) < 2**32):
                return
            key = ("client", host, sid, activity)
            values = (eid, pid, f.get("name"), f.get("value", "").rstrip("."))
        else:
            return
        if key in self.overflow:
            return
        if self.count >= 131072:
            self.count = min(self.count + 1, 131073)
            return
        bucket = self.groups[key]
        if len(bucket) >= 4096:
            self.overflow.add(key)
            return
        bucket.append(Record(ident, event.timestamp, host, channel, rid, values))
        self.count += 1

    def _within(self, key, start, end):
        group = self.groups.get(key, ())
        lo = bisect_left(group, start, key=lambda r: r.when)
        hi = bisect_right(group, end, key=lambda r: r.when)
        return group[lo:hi]

    def _inbound(self, host, sid, install, request):
        key = ("login", host, sid)
        if key in self.overflow:
            return []
        logins = self._within(key, install.when - 1200, request.when)
        if not 1 <= len(logins) <= 12 or any(r.when >= install.when for r in logins):
            return []
        identities = {(r.values[0], r.values[1], r.values[2], r.values[4]) for r in logins}
        if len(identities) != 1:
            return []
        name, domain, addr, logon_type = identities.pop()
        if not ACCOUNT.fullmatch(name) or not ACCOUNT.fullmatch(domain) or logon_type != "10" or not addr:
            return []
        auth_key = ("auth", host, name, addr)
        if auth_key in self.overflow:
            return []
        pairs = []
        active = False
        for login in logins:
            end_key = ("end", host, sid, login.values[3])
            if end_key in self.overflow:
                return []
            active |= not self._within(end_key, login.when, request.when)
            matches = self._within(auth_key, login.when - 5, login.when)
            if len(matches) != 1 or matches[0].values[0] not in {"", domain}:
                return []
            pairs.extend((("auth", matches[0]), ("login", login)))
        native = {(f.channel, f.native_id) for _, f in pairs}
        # Earlier closed logons still establish successful external entry. At least
        # one independently paired logon must remain unclosed across the later actions.
        return pairs if active and len(native) == len(pairs) else []

    def apply(self, rows):
        if self.count > 131072:
            return
        from .detection import Observation
        for group in self.groups.values():
            group.sort(key=lambda f: f.when)
        retained = {r.ident: r for r in rows}
        for key, attempts in self.groups.items():
            if key[0] != "client" or key in self.overflow or len(attempts) != 2:
                continue
            _, host, sid, _ = key
            first, second = attempts
            op1, pid1, title, target = first.values
            op2, pid2, name, value = second.values
            addr = _address(value)
            if (op1 != "1024" or op2 != "1102" or title != "server name" or name != "serveraddress"
                    or pid1 != pid2 or first.native_id == second.native_id or not 0 < second.when-first.when <= 90
                    or not HOSTNAME.fullmatch(target) or target in {"localhost", host, host.split(".")[0]}
                    or not addr or not any(addr in net for net in PRIVATE)
                    or _address(target) is not None and _address(target) != addr):
                continue
            service_key = ("service", host, sid)
            installs = self._within(service_key, first.when - 1200, second.when)
            if (service_key in self.overflow or len(installs) != 1 or not installs[0].values[0]
                    or installs[0].when >= first.when):
                continue
            install = installs[0]
            pairs = self._inbound(host, sid, install, second)
            if not pairs:
                continue
            linked = [*pairs, ("service", install), ("client", first), ("client", second)]
            for kind, fact in linked:
                tactic, reason = REASONS[kind]
                row = retained.get(fact.ident)
                if row is None:
                    row = Observation(fact.ident, fact.when, "windows", host.split(".")[0], "event",
                                      (reason, ""), (), (), [], host_identity=host,
                                      windows_event=(host, fact.channel, fact.native_id, fact.when))
                    rows.append(row)
                    retained[fact.ident] = row
                signal = (tactic, 93, reason)
                if signal not in row.corroborated_signals:
                    row.corroborated_signals.append(signal)
                row.review_note = ("The native records identify the same account on one computer. "
                                   "The RDP client records an internal connection request; the remote outcome is unknown.")

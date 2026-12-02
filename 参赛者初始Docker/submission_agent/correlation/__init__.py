"""Scenario-local indexes for process, authentication, and network evidence."""
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime
from pathlib import Path
import re


PROCESS_LIFECYCLE = ("process", "process_start", "process_exit")


def timestamp(event):
    if event.timestamp:
        try:
            value = datetime.fromisoformat(event.timestamp.replace("Z", "+00:00"))
        except ValueError:
            return None
        if value.tzinfo is not None:
            return value.timestamp()
    return None


def host(event):
    name = (event.hostname or "").lower().rstrip(".")
    directory = Path(event.filepath).parent.name.lower()
    return directory if name and directory.split(".")[0] == name else name


def image(value):
    return (value or "").replace("\\", "/").lower()



_DEVICE_IMAGE = re.compile(r"^/device/harddiskvolume\d+(/.+)$")


def _same_process_image(observed, birth, device_path):
    if observed == birth:
        return bool(observed)
    if device_path and (device := _DEVICE_IMAGE.fullmatch(observed)):
        return bool(re.fullmatch(r"[a-z]:/.+", birth) and device[1] == birth[2:])
    return False


def number(value):
    if isinstance(value, str):
        try:
            return int(value, 16 if value.lower().startswith("0x") else 10)
        except ValueError:
            return None
    return value if isinstance(value, int) else None


def flow_tuple(event):
    raw = event.raw
    return (raw.get("SourceIp"), number(raw.get("SourcePort")), event.dst_ip,
            number(raw.get("DestinationPort")), str(raw.get("Protocol", "")).lower())


def process_identity(event):
    guid = event.raw.get("ProcessGuid")
    if not guid and event.raw.get("SourceType") == "ecar" and event.event_type in ("module", "file"):
        guid = event.raw.get("actorID")
    if not guid and event.process_key:
        guid = event.process_key.rsplit(":", 1)[-1]
    if guid and host(event):
        return host(event), guid.lower()
    return None


def sessions(event):
    machine = host(event)
    if not machine:
        return
    for name in ("SessionId", "LogonId", "LogonGuid"):
        value = event.raw.get(name)
        if value and str(value).lower() not in ("-", "0", "0x0", "{00000000-0000-0000-0000-000000000000}"):
            yield machine, name, str(value).lower()


def same_account(left, right):
    lhs, rhs = left.raw, right.raw
    if lhs.get("UserSid") and rhs.get("UserSid") and "-" not in (lhs["UserSid"], rhs["UserSid"]):
        return lhs["UserSid"].lower() == rhs["UserSid"].lower()
    def parts(fields):
        user = fields.get("User") or ""
        domain, separator, name = user.partition("\\")
        if separator:
            return domain.lower(), name.lower()
        if fields.get("SourceType") in ("sysmon", "windows_security") or fields.get("UserDomain"):
            return (fields.get("UserDomain") or "").lower(), user.lower()
        return "", user
    ld, lu = parts(lhs)
    rd, ru = parts(rhs)
    return bool(lu and lu != "-" and lu == ru and (not ld or not rd or ld == rd))


class EvidenceIndex:
    def __init__(self, events):
        self.process = defaultdict(list)
        self.lifecycle = defaultdict(list)
        self.pid = defaultdict(list)
        self.pid_exits = defaultdict(list)
        self.by_parent = defaultdict(list)
        self.session = defaultdict(list)
        self.auth = defaultdict(list)
        self.flow = defaultdict(list)
        self.zeek = defaultdict(list)
        self.files = defaultdict(list)
        for event in events:
            raw, kind = event.raw, event.event_type
            if kind in (*PROCESS_LIFECYCLE, "network", "module", "file", "other") and (key := process_identity(event)):
                self.process[key].append(event)
                if kind in PROCESS_LIFECYCLE and (when := timestamp(event)) is not None:
                    self.lifecycle[key].append((when, event))
            if kind == "process" and event.parent_process_key and host(event):
                self.by_parent[host(event), event.parent_process_key.rsplit(":", 1)[-1].lower()].append(event)
            if kind in ("process", "process_exit") and (pid := number(raw.get("ProcessId"))) and (machine := host(event)):
                (self.pid if kind == "process" else self.pid_exits)[machine, pid].append(event)
            if kind == "session":
                for key in sessions(event):
                    self.session[key].append(event)
                if host(event) and (user := raw.get("User")):
                    self.auth[host(event), user].append(event)
            if raw.get("SourceType") != "zeek":
                continue
            if raw.get("ZeekType") == "conn" and all(key := flow_tuple(event)):
                self.flow[key].append(event)
            sensor = raw.get("Sensor")
            if uid := raw.get("uid"):
                self.zeek[sensor, uid].append(event)
            for uid in raw.get("conn_uids", ()) or ():
                self.zeek[sensor, uid].append(event)
            if fid := raw.get("fuid") or (raw.get("id") if kind == "certificate" else None):
                self.files[sensor, fid].append(event)
            if kind == "certificate" and (fingerprint := raw.get("fingerprint")):
                self.files[sensor, ("fingerprint", fingerprint)].append(event)
        self.pid_starts = {}
        for key, births in self.pid.items():
            pairs = sorted((t, e.physical_id, e) for e in births if (t := timestamp(e)) is not None)
            self.pid[key] = pairs
            self.pid_starts[key] = [p[0] for p in pairs]

    def owner(self, event, window=600):
        when = timestamp(event)
        if when is None or not host(event):
            return None
        if key := process_identity(event):
            related = self.lifecycle.get(key, ())
            last_exit = max((t for t, e in related if e.event_type == "process_exit" and t < when),
                            default=float("-inf"))
            births = [(t, e) for t, e in related if e.event_type != "process_exit"
                      and last_exit < t and 0 <= when - t <= window]
            _, birth = max(births, default=(None, None), key=lambda pair: (
                pair[1].event_type == "process", pair[0],
                bool(pair[1].command_line and (pair[1].parent_process_key or pair[1].raw.get("ParentImage"))),
                pair[1].physical_id,
            ))
            return birth
        elif pid := number(event.raw.get("ProcessId")):
            key = host(event), pid
            offset = bisect_right(self.pid_starts.get(key, ()), when)
            if not offset:
                return None
            start, _, birth = self.pid[key][offset - 1]
            # Reuse is resolved before matching image. An older instance cannot win.
            if offset > 1 and self.pid[key][offset - 2][0] == start:
                return None
            observed = image(event.raw.get("Image"))
            device_path = event.raw.get("EventID") == 5156
            if any((t := timestamp(e)) is not None and start <= t < when
                   and (not image(e.raw.get("Image")) or _same_process_image(observed, image(e.raw.get("Image")), device_path))
                   for e in self.pid_exits[key]):
                return None
            return birth if when - start <= window and _same_process_image(observed, image(birth.raw.get("Image")), device_path) else None
        return None

    def parent_process(self, event, window=600):
        when, machine = timestamp(event), host(event)
        if when is None or not machine or not event.parent_process_key:
            return None
        key = machine, event.parent_process_key.rsplit(":", 1)[-1].lower()
        related = self.lifecycle.get(key, ())
        last_exit = max((t for t, e in related if t <= when and e.event_type == "process_exit"),
                        default=float("-inf"))
        return max((e for t, e in related if e.event_type == "process" and last_exit < t <= when
                    and when - t <= window and e.physical_id != event.physical_id),
                   key=lambda e: (timestamp(e), e.physical_id), default=None)

    def same_process_records(self, seed, kind):
        """Find matching Windows records using PID, image, host, and close timestamps."""
        pid, when = number(seed.raw.get("ProcessId")), timestamp(seed)
        if pid is None or when is None:
            return []
        key = host(seed), pid
        events = (e for _, _, e in self.pid[key]) if kind == "process" else iter(self.pid_exits[key])
        return [e for e in events if e is not seed and e.raw.get("SourceType") != seed.raw.get("SourceType")
                and image(e.raw.get("Image")) == image(seed.raw.get("Image"))
                and (t := timestamp(e)) is not None and abs(t - when) <= 2]

    def network_group(self, event):
        key, when = flow_tuple(event), timestamp(event)
        if when is None or not all(key):
            return []
        matches = [e for e in self.flow.get(key, ()) if (t := timestamp(e)) is not None and abs(t - when) <= 3]
        if len(matches) != 1:
            return []
        return self.zeek_connection_records(matches[0], when)

    def zeek_connection_records(self, connection, when):
        sensor, uid = connection.raw.get("Sensor"), connection.raw.get("uid")
        if not sensor or not uid:
            return []
        related = {e.physical_id: e for e in self.zeek[sensor, uid]}
        for e in tuple(related.values()):
            for ref in e.raw.get("cert_chain_fuids", ()) or ():
                related.update((f.physical_id, f) for f in self.files[sensor, ref])
            for ref in e.raw.get("cert_chain_fps", ()) or ():
                related.update((f.physical_id, f) for f in self.files[sensor, ("fingerprint", ref)])
        return sorted((e for e in related.values() if (t := timestamp(e)) is not None and abs(t - when) <= 60),
                      key=lambda e: (timestamp(e), e.physical_id))

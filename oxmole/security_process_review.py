"""Expose original Security audit evidence to the model through observed process lifetimes."""

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
import re

from .windows_browser_delivery import SECURITY, same_path, volume_path, wfp_permit


STAGED = re.compile(r"(?:users\\[^\\]+\\|windows\\temp\\|programdata\\|temp\\).+\.(?:exe|com|scr)$")
SHELL = re.compile(r"windows\\(?:system32|syswow64)\\(?:windowspowershell\\v1\.0\\powershell|"
                   r"wscript|cscript|mshta|cmd|rundll32)\.exe$")
MAX_FACTS = 65536


def _retained_path(path):
    _, suffix = volume_path(path)
    return bool(STAGED.fullmatch(suffix) or SHELL.fullmatch(suffix))


@dataclass(slots=True)
class Boundary:
    when: float
    ident: str
    image: str


class SecurityProcessReview:
    def __init__(self):
        self.boundaries = defaultdict(list)
        self.permits = defaultdict(list)
        self.count = 0
        self.overfull = set()

    def feed(self, ident, e):
        if (e.source != "windows" or e.event_id not in {"4688", "4689", "5156"} or e.timestamp is None
                or e.fields.get("provider") != SECURITY or e.fields.get("channel") != "security"
                or self.count > MAX_FACTS):
            return
        if e.event_id == "5156":
            permit = wfp_permit(e)
            if (not permit or permit.direction != "outbound" or permit.local_ip == permit.remote_ip
                    or not _retained_path(permit.application)):
                return
            key = (permit.host, permit.partition, permit.pid)
            bucket = self.permits[key]
            fact = (permit, ident)
        else:
            f = e.fields
            host = f.get("computer", "").rstrip(".")
            parts = e.path.split("/")
            if not host or len(parts) < 3 or parts[0] != "data" or not parts[1] or not e.pid:
                return
            key = (host, parts[1], e.pid)
            bucket = self.boundaries[key]
            # A later creation with an uninteresting or missing image still closes the old PID.
            fact = Boundary(e.timestamp, ident, f.get("newprocessname", "") if e.event_id == "4688" else "")
        if key in self.overfull:
            return
        if len(bucket) >= 512:
            self.overfull.add(key)
            return
        bucket.append(fact)
        self.count += 1

    def apply(self, rows):
        if self.count > MAX_FACTS or not self.permits:
            return
        from .detection import Observation
        retained = {r.ident: r for r in rows}
        for key, effects in self.permits.items():
            bounds = self.boundaries.get(key)
            if not bounds or key in self.overfull:
                continue
            bounds.sort(key=lambda b: b.when)
            lifetimes = defaultdict(list)
            for permit, ident in effects:
                index = bisect_right(bounds, permit.stamp, key=lambda b: b.when) - 1
                if index < 0:
                    continue
                birth = bounds[index]
                # Coarse clocks give no order within a second. Require a unique
                # earlier creation and agreement of the entire executable path.
                if (index > 0 and bounds[index-1].when == birth.when
                        or not 0 < permit.stamp - birth.when <= 300
                        or not same_path(birth.image, permit.application)):
                    continue
                lifetimes[birth.ident].append((permit, ident))
            for birth_id, series in lifetimes.items():
                birth = retained.get(birth_id)
                if not birth:
                    continue
                by_destination = defaultdict(list)
                for permit, ident in series:
                    by_destination[permit.remote_ip, permit.remote_port, permit.protocol].append((permit, ident))
                for (remote, port, protocol), items in by_destination.items():
                    if (len({p.local_port for p, _ in items}) < 2 or
                            len({(p.local_ip, p.application) for p, _ in items}) != 1):
                        continue
                    # A few distinct permitted sockets make a review lead. No TCP
                    # completion, transferred bytes, attacker, or tactic is inferred.
                    group = ("review-process-sockets", *key, birth_id, remote, str(port), protocol)
                    birth.review_keys = (*birth.review_keys, group)
                    local_ports = set()
                    for permit, ident in sorted(items, key=lambda x: (x[0].stamp, x[1])):
                        if permit.local_port in local_ports:
                            continue
                        local_ports.add(permit.local_port)
                        row = retained.get(ident)
                        if row is None:
                            row = Observation(ident, permit.stamp, "windows", birth.host, "flow",
                                              (permit.application, ""), (), (), [], review_only=True,
                                              host_identity=birth.host_identity)
                            rows.append(row)
                            retained[ident] = row
                        row.review_keys = (*row.review_keys, group)
                        row.review_activity = (permit.application, f"Outbound {protocol.upper()} permit "
                                               f"{permit.local_ip}:{permit.local_port} to {remote}:{port}")
                        if len(local_ports) == 3:
                            break

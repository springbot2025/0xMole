"""Identify observed web wordlist scans from request outcomes in one client stream."""

from collections import Counter, defaultdict
from ipaddress import ip_address
import re

from .event import Event


TOOL = re.compile(r"(?:^|[^a-z])(?:gobuster|dirbuster|dirb|ffuf|feroxbuster|nikto|wfuzz|nmap scripting engine)(?:[^a-z]|$)")
ASSET = re.compile(r"\.(?:css|js|mjs|png|jpe?g|webp|gif|ico|svg|woff2?|ttf|map|avif)$")
COMPONENT = re.compile(r"^((?:/[a-z0-9_.-]+){0,5}/(?:plugins|modules|themes|extensions|addons))/"
                       r"([a-z0-9][a-z0-9_-]{0,99})(?:/|$)")
TARGETS = (
    re.compile(r"/\.(?:git|svn|hg)(?:/|$)"),
    re.compile(r"/(?:\.env(?:\.|$)|\.ssh(?:/|$)|\.htpasswd(?:$|/))"),
    re.compile(r"/(?:phpmyadmin|admin(?:istrator)?|wp-admin|manager|console)(?:/|$)"),
    re.compile(r"(?:/(?:backup|dump|config)(?:/|\.|$)|\.(?:bak|sql|old|conf)$)"),
    re.compile(r"/(?:server-status|server-info|actuator|phpinfo\.php)(?:/|$)"),
)


def scan_request(event: Event):
    if (event.source != "web" and not (event.source == "zeek" and event.path.endswith("/http.json"))
            or event.timestamp is None):
        return None
    fields = event.fields
    if fields.get("method") not in {"get", "head"} or fields.get("status_code") not in {"401", "403", "404", "410"}:
        return None
    path = fields.get("uri", "").partition("?")[0]
    if (not path.startswith("/") or path.startswith("//") or len(path) > 256 or
            not path.isprintable() or ASSET.search(path)):
        return None
    agent = fields.get("user_agent", "")
    if len(agent) > 256:
        return None
    scanner = bool(TOOL.search(agent))
    component = COMPONENT.match(path) if fields.get("method") == "head" and not scanner else None
    if not scanner and not component and fields.get("referrer", fields.get("referer", "")) not in {"", "-"}:
        return None
    try:
        client = str(ip_address(event.src_ip))
    except ValueError:
        return None
    service = (fields.get("vhost", "") if event.source == "web" else
               (fields.get("host", ""), event.dst_ip, fields.get("id.resp_p", "")))
    scope = (event.path, service, client, agent, component[1] if component else "")
    family = next((i for i, pattern in enumerate(TARGETS) if pattern.search(path)), None)
    return scope, path, family, scanner, component[2] if component else path


def refine_web_scans(records):
    groups = defaultdict(list)
    for row, (scope, path, family, scanner, target_key) in records:
        groups[scope].append((row, path, family, scanner, target_key))
    for scope, batch in groups.items():
        if len(batch) < 8:
            continue
        batch.sort(key=lambda item: (item[0].timestamp, item[0].ident))
        paths, families = Counter(), Counter()
        start = emitted = 0
        last_seen = {}
        component_scan = bool(scope[-1])
        for end, (row, path, family, scanner, target_key) in enumerate(batch):
            while row.timestamp - batch[start][0].timestamp > 60:
                _, _, category, _, expired = batch[start]
                paths[expired] -= 1
                if not paths[expired]:
                    del paths[expired]
                if category is not None:
                    families[category] -= 1
                    if not families[category]:
                        del families[category]
                start += 1
            paths[target_key] += 1
            if family is not None:
                families[family] += 1
            if not ((component_scan and len(paths) >= 12) or (scanner and len(paths) >= 8)
                    or (len(paths) >= 24 and len(families) >= 3)):
                continue
            for i in range(max(start, emitted), end + 1):
                hit, target, _, _, _ = batch[i]
                if hit.timestamp - last_seen.get(target, float("-inf")) > 60:
                    reason = "observed-component-enumeration" if component_scan else "observed-wordlist-scanning"
                    hit.corroborated_signals.append(("TA0043", 80, reason))
                last_seen[target] = hit.timestamp
            emitted = end + 1

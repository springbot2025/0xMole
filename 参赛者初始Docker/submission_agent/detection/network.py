"""Independent Web and DNS findings from timed, repeated observations."""
from collections import Counter, defaultdict, deque
from math import log2

from ..correlation import host, timestamp


def _first_burst(observations, *, window, minimum):
    """Return a representative at confirmation and two records from its window."""
    if len(observations) < minimum:
        return None
    distinct = Counter()
    recent = deque()
    ordered = sorted(observations, key=lambda item: (item[0], item[2].filepath, item[2].linenumber))
    for when, value, event in ordered:
        while recent and when - recent[0][0] > window:
            _, expired, _ = recent.popleft()
            distinct[expired] -= 1
            if not distinct[expired]:
                del distinct[expired]
        if value not in distinct and len(distinct) == minimum - 1:
            first_value = recent[0][1]
            peer = next(record for _, key, record in recent if key != first_value)
            return event, (recent[0][2], peer)
        distinct[value] += 1
        recent.append((when, value, event))
    return None


def _web_route(event):
    raw = event.raw
    if event.event_type == "web":
        request = raw.get("Request", "").split()
        if len(request) != 3:
            return None
        method, target, _ = request
        client, server, status = raw.get("SourceIp"), host(event), raw.get("StatusCode")
    else:
        method, target, status = raw.get("method"), raw.get("uri"), raw.get("status_code")
        client, server = raw.get("SourceIp"), raw.get("host") or event.dst_ip
    if method not in ("GET", "HEAD") or status not in (403, 404) or not client or not server:
        return None
    if not isinstance(target, str) or not target.startswith("/"):
        return None
    return (client, server, method), target.partition("?")[0]


def _dns_payload(event):
    client, name = event.raw.get("SourceIp"), event.raw.get("query")
    if not client or not isinstance(name, str):
        return None
    labels = name.lower().rstrip(".").split(".")
    if len(labels) < 3:
        return None
    payload = "".join(labels[:-2])
    if len(payload) < 60:
        return None
    size = len(payload)
    entropy = -sum((count / size) * log2(count / size) for count in Counter(payload).values())
    if entropy >= 4.3:
        return (event.raw.get("Sensor"), client, ".".join(labels[-2:])), payload
    return None


def find_network_activity(events, add):
    web, dns = defaultdict(list), defaultdict(list)
    for event in events:
        if event.event_type in ("web", "http"):
            observation, groups = _web_route(event), web
        elif event.event_type == "dns":
            observation, groups = _dns_payload(event), dns
        else:
            continue
        if observation and (when := timestamp(event)) is not None:
            key, value = observation
            groups[key].append((when, value, event))

    for (client, server, method), records in web.items():
        if match := _first_burst(records, window=60, minimum=20):
            event, evidence = match
            add(event, 0.80, "web_reconnaissance", "同一来源在一分钟内探测至少 20 个不同的拒绝或不存在路径",
                tactics=["TA0043"], action=f"web-scan:{client}:{server}:{method}", evidence=evidence)
    confirmed = {}
    for (sensor, client, suffix), records in dns.items():
        if match := _first_burst(records, window=300, minimum=12):
            event, evidence = match
            add(event, 0.84, "dns_exfiltration", "同一客户端在五分钟内向同一 DNS 后缀发送至少 12 条不同的高熵长查询",
                tactics=["TA0010"], action=f"dns-transfer:{client}:{suffix}", evidence=evidence)
            ordered = sorted(records, key=lambda row: row[0])
            anchor = timestamp(event)
            for when, _, query in ordered:
                if abs(when - anchor) > 300:
                    continue
                raw = query.raw
                action = f"dns-observation:{query.physical_id}"
                if query is not event:
                    add(query, 0.79, "dns_exfiltration", "同一客户端在已确认的 DNS 窗口内发出的高熵长查询",
                        action=action, evidence=[event])
                if sensor:
                    key = sensor, raw["query"].lower().rstrip("."), int(when)
                    confirmed[key] = query
    if not confirmed:
        return
    query_counts = Counter()
    for event in events:
        if event.event_type == "dns" and (name := event.raw.get("query")) and (when := timestamp(event)) is not None:
            key = event.raw.get("Sensor"), name.lower().rstrip("."), int(when)
            if key in confirmed:
                query_counts[key] += 1
    for event in events:
        if event.event_type != "dns" or event.raw.get("query"):
            continue
        parts = event.raw.get("Message", "").split()
        when = timestamp(event)
        if len(parts) < 3 or parts[0] not in ("forwarded", "reply") or when is None:
            continue
        key = event.raw.get("Sensor"), parts[1].lower().rstrip("."), int(when)
        if query_counts[key] == 1:
            query = confirmed[key]
            add(event, 0.78, "dns_exfiltration", "同一解析器、查询名与秒级时间对应的转发或响应",
                action=f"dns-related:{event.physical_id}", evidence=[query])

"""Bounded scene briefing so the model can relate a candidate to the confirmed intrusion."""

from collections import Counter

from ..correlation import host, image

_LIMIT = 8
_VALUE_BYTES = 80
_GENERIC_ACCOUNTS = {"system", "local service", "network service", "nt authority\\system",
                     "nt authority\\local service", "nt authority\\network service", "-", "n/a"}
_IGNORED_IPS = {"127.0.0.1", "::1", "0.0.0.0", "-", "::", "255.255.255.255"}


def _clip(value) -> str:
    return str(value).encode("utf-8", errors="replace")[:_VALUE_BYTES].decode("utf-8", errors="ignore")


def scene_context(events, analysis) -> dict | None:
    """Summarize entities seen in selected high-confidence evidence; None when nothing is confirmed."""
    threshold = analysis["selection"]["thresholds"]["minimum_evidence"]
    anchors = [c for c in analysis["candidates"] if c.get("selected") and c["score"] >= threshold]
    if not anchors:
        return None
    wanted = {c["physical_id"] for c in anchors}
    hosts, accounts, ips, processes = Counter(), Counter(), Counter(), Counter()
    times = []
    for event in events:
        if event.physical_id not in wanted:
            continue
        raw = event.raw
        if machine := host(event) or raw.get("Sensor"):
            hosts[_clip(machine)] += 1
        user = raw.get("User")
        if isinstance(user, str) and user.strip() and user.strip().lower() not in _GENERIC_ACCOUNTS:
            accounts[_clip(user.strip())] += 1
        for field in ("SourceIp", "DestinationIp"):
            value = raw.get(field)
            if isinstance(value, str) and value and value not in _IGNORED_IPS:
                ips[_clip(value)] += 1
        executable = image(str(raw["Image"])) if raw.get("Image") else ""
        if executable:
            processes[_clip(executable.rsplit("/", 1)[-1])] += 1
        if event.timestamp:
            times.append(event.timestamp[:19])
    context = {
        "confirmed_records": len(anchors),
        "tactics": sorted({t for c in anchors for t in c["tactics"]}),
        "hosts": [name for name, _ in hosts.most_common(_LIMIT)],
        "accounts": [name for name, _ in accounts.most_common(_LIMIT)],
        "ips": [name for name, _ in ips.most_common(_LIMIT)],
        "processes": [name for name, _ in processes.most_common(_LIMIT)],
    }
    if times:
        context["window"] = [min(times), max(times)]
    return {key: value for key, value in context.items() if value}

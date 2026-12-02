"""Identify unusual behavior directly from Zeek connection observations."""

from collections import Counter, defaultdict
from statistics import median

from ..correlation import flow_tuple, number, timestamp


def connection_behavior(event):
    raw = event.raw
    return raw.get("service"), raw.get("SourceIp"), event.dst_ip, raw.get("DestinationPort")


def find_zeek_connections(events, index, add):
    ssh = defaultdict(list)
    tls = []
    for event in events:
        if event.raw.get("ZeekType") != "conn":
            continue
        service, client, destination, port = connection_behavior(event)
        if not client or not destination or port is None:
            continue
        if service == "ssh" and (when := timestamp(event)) is not None:
            ssh[client, destination, port].append((when, event))
        elif service == "ssl":
            tls.append(event)

    for records in ssh.values():
        # Deduplicate sensor observations before calculating frequency or volume.
        flows = []
        latest = {}
        for when, event in sorted(records, key=lambda row: row[0]):
            key = flow_tuple(event)
            if key in latest and when - latest[key][0] <= 1:
                latest[key][1].append(event)
            else:
                cluster = (when, [event])
                latest[key] = cluster
                flows.append(cluster)
        for position, (when, observed) in enumerate(flows):
            response = max(number(e.raw.get("resp_bytes")) or 0 for e in observed)
            if response < 1024 * 1024:
                continue
            prior = []
            for index_in_flow in range(position - 1, -1, -1):
                previous, peers = flows[index_in_flow]
                if when - previous > 900:
                    break
                prior.append((previous, peers))
            if len(prior) < 3:
                continue
            typical = median(max(number(e.raw.get("resp_bytes")) or 0 for e in peers) for _, peers in prior)
            if typical <= 0 or response < 10 * typical:
                continue
            reason = f"同端点 15 分钟内共 {len(prior) + 1} 次 SSH 连接，末次响应 {response} 字节，超过前序中位数十倍"
            anchor = observed[0]
            for _, peers in [*prior, (when, observed)]:
                for event in peers:
                    add(event, 0.86 if event in observed else 0.79, "zeek_ssh", reason,
                        tactics=["TA0009"] if event in observed else [],
                        action=f"ssh-observation:{event.physical_id}",
                        evidence=[peer for peer in peers if peer is not event] + ([anchor] if event not in observed else []))

    pair_counts = Counter(connection_behavior(event)[1:] for event in tls)
    for event in tls:
        if pair_counts[connection_behavior(event)[1:]] > 2 or (when := timestamp(event)) is None:
            continue
        related = index.zeek_connection_records(event, when)
        for handshake in related:
            if handshake.event_type != "tls" or not handshake.raw.get("established") or handshake.raw.get("server_name"):
                continue
            cert = next((peer for peer in related if peer.event_type == "certificate"
                         and peer.raw.get("host_cert") and peer.raw.get("certificate.subject")
                         and peer.raw["certificate.subject"] == peer.raw.get("certificate.issuer")), None)
            if cert:
                add(event, 0.80, "zeek_tls", "低频端点对的 TLS 握手成功且无 SNI，关联到自签名服务端证书",
                    tactics=["TA0011"], action=f"tls-observation:{event.physical_id}", evidence=[handshake, cert])
                break

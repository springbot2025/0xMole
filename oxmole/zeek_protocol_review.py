"""Read-only evidence from Zeek application analyzers and their original connection/file IDs."""

from collections import defaultdict
from ipaddress import ip_address
from math import isfinite
import re

from .event import ZEEK_IDENTIFIER, zeek_sensor


PE_FILE = "analyzed-portable-executable"
MAIL_FILE = "mail-attachment-record"
RPC_FLOW = "rpc-on-observed-connection"
WORD = re.compile(r"[a-z][a-z0-9_.-]{0,55}\Z", re.I)


def _id(value):
    return (
        value
        if isinstance(value, str)
        and ZEEK_IDENTIFIER.fullmatch(value)
        and value.lower() not in {"-", "null", "none"}
        else ""
    )


def _tuple(event):
    f = event.fields
    try:
        src, dst = ip_address(event.src_ip), ip_address(event.dst_ip)
        ports = [int(f[k]) for k in ("id.orig_p", "id.resp_p")]
    except (KeyError, ValueError):
        return ()
    return (
        (str(src), str(ports[0]), str(dst), str(ports[1]))
        if all(0 < p <= 65535 for p in ports)
        else ()
    )


def project(e, record, kind):
    if e.source != "zeek" or e.timestamp is None:
        return None, ()
    f = e.fields
    sensor = zeek_sensor(e)
    uid = _id(record.get("uid"))
    if kind == "pe":
        ident = _id(record.get("id"))
        machine = f.get("machine", "")
        if (
            not ident
            or not WORD.fullmatch(machine)
            or f.get("is_exe") not in {"true", "false", "t", "f"}
        ):
            return None, ()
        details = " ".join(
            k + "=" + f[k]
            for k in ("is_exe", "has_cert_table", "uses_aslr", "has_debug_data")
            if f.get(k) in {"true", "false", "t", "f"}
        )
        return ("Portable executable analyzer " + machine, details), (
            ("zeek-pe-file", sensor, ident),
        )
    if kind == "smtp" and uid:
        depth = f.get("trans_depth", "")
        if not depth.isdecimal() or len(depth) > 8:
            return None, ()
        ids = record.get("fuids", [])
        if (
            not isinstance(ids, list)
            or len(ids) > 24
            or not all(_id(x) for x in ids)
            or len(set(ids)) != len(ids)
        ):
            return None, ()
        raw_code = f.get("last_reply", "")[:3]
        code = raw_code if re.fullmatch(r"[245]\d\d", raw_code) else "unreported"
        return (
            "SMTP transaction " + depth,
            f"server reply={code}, listed MIME entities={len(ids)}",
        ), tuple(("zeek-smtp-file", sensor, uid, obj) for obj in ids)
    if kind == "files":
        obj = _id(record.get("fuid"))
        if not obj:
            return None, ()
        raw_uids = record.get("conn_uids")
        if raw_uids is not None:
            conn = (
                _id(raw_uids[0])
                if isinstance(raw_uids, list) and len(raw_uids) == 1
                else ""
            )
            uid = conn if conn and (not uid or uid == conn) else ""
        analyzers = record.get("analyzers", [])
        keys = []
        if isinstance(analyzers, list) and "PE" in analyzers:
            keys.append(("zeek-pe-file", sensor, obj))
        if uid and f.get("source") == "smtp":
            keys.append(("zeek-smtp-file", sensor, uid, obj))
        return None, tuple(keys)
    if kind in {"conn", "dce_rpc"} and uid:
        if kind == "conn" and (
            f.get("proto") != "tcp"
            or not any(
                service in {"dce_rpc", "dce-rpc"}
                for service in f.get("service", "").split(",")
            )
        ):
            return None, ()
        endpoints = _tuple(e)
        if not endpoints:
            return None, ()
        if kind == "conn":
            try:
                duration = float(f["duration"])
            except (ValueError, KeyError):
                return None, ()
            if not isfinite(duration) or not 0 <= duration <= 86400:
                return None, ()
            return None, (
                ("zeek-rpc-flow", sensor, uid, *endpoints, str(e.timestamp + duration)),
            )
        endpoint, op = f.get("endpoint", ""), f.get("operation", "")
        if WORD.fullmatch(endpoint) and WORD.fullmatch(op):
            return (
                f"RPC interface {endpoint}",
                f"recorded operation {op}; authorization and contents unknown",
            ), (("zeek-rpc-call", sensor, uid, *endpoints),)
    return None, ()


def relations(rows):
    buckets = defaultdict(list)
    overflow = set()
    for i, row in enumerate(rows):
        for key in row.review_keys:
            if key[0] in {
                "zeek-pe-file",
                "zeek-smtp-file",
                "zeek-rpc-call",
                "zeek-rpc-flow",
            }:
                group = ("rpc", *key[1:7]) if key[0].startswith("zeek-rpc-") else key
                if group in overflow:
                    continue
                entries = buckets[group]
                if len(entries) >= 128:
                    overflow.add(group)
                    del buckets[group]
                else:
                    entries.append((i, key))
    edges = defaultdict(dict)
    for key, entries in buckets.items():
        if key[0] == "rpc":
            flows = [(i, float(k[-1])) for i, k in entries if k[0] == "zeek-rpc-flow"]
            if len(flows) != 1:
                continue
            flow, end = flows[0]
            for i, k in entries:
                if (
                    k[0] == "zeek-rpc-call"
                    and rows[flow].timestamp <= rows[i].timestamp <= end + 1
                ):
                    edges[flow][i] = edges[i][flow] = RPC_FLOW
        elif len(entries) == 2:
            a, b = (i for i, _ in entries)
            needed = "pe" if key[0] == "zeek-pe-file" else "smtp"
            if {rows[a].kind, rows[b].kind} == {"files", needed} and abs(
                rows[a].timestamp - rows[b].timestamp
            ) <= 300:
                relation = PE_FILE if needed == "pe" else MAIL_FILE
                edges[a][b] = edges[b][a] = relation
    return edges

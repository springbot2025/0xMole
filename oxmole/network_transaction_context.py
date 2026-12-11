"""Correlate typed Zeek transactions on one sensor without sharing raw URLs or query data."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from hashlib import blake2s
from ipaddress import ip_address
from math import isfinite

from .connection_context import _integer
from .network_multiservice import observer
from .network_tool_transfers import _file_response, scalar, scalar_mime

ARCHIVE = {
    "application/zip",
    "application/x-zip-compressed",
    "application/x-7z-compressed",
}
PE = {
    "application/x-dosexec",
    "application/vnd.microsoft.portable-executable",
    "application/x-msdownload",
}
JSON = {"text/json", "application/json"}
MIME = (
    ARCHIVE
    | PE
    | JSON
    | {
        "text/plain",
        "text/html",
        "application/octet-stream",
        "application/x-executable",
        "application/pdf",
        "application/pkix-cert",
        "application/pkcs7-mime",
    }
)
OPAQUE_PATH = re.compile(
    r"/(?:[a-z0-9._-]{1,64}/){0,5}(?:[0-9a-f]{20,64}|"
    r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})",
    re.IGNORECASE,
)
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,30}")
LOCAL_IP_LOOKUP = {
    "ip-api.com": {"/json", "/json/"},
    "ipinfo.io": {"/json", "/ip"},
    "api.ipify.org": {"/", ""},
    "ifconfig.me": {"/ip"},
    "checkip.amazonaws.com": {"/", ""},
}
MAX_KEYS = 65536
MAX_PER_CLIENT = 512


def _own_address(host, uri):
    path, _, query = uri.partition("?")
    return path in LOCAL_IP_LOOKUP.get(host, ()) and query in {
        "",
        "format=json",
        "format=text",
    }


def _seconds(value):
    try:
        x = float(value)
    except (TypeError, ValueError):
        return None
    return x if isfinite(x) and x >= 0 else None


@lru_cache(maxsize=3072)
def _tag(value):
    return blake2s(value.encode("utf-8"), digest_size=6).hexdigest()


def _client(agent):
    if re.fullmatch(r"microsoft bits/[0-9.]{1,12}", agent):
        return "BITS"
    if re.match(r"mozilla\s*/\s*[0-9.]+", agent):
        return "browser"
    if agent.startswith(("curl/", "wget/")):
        return "CLI"
    return "other"


def _mime(v):
    x = scalar_mime(v)
    return x if x in MIME else "other" if x and x != "-" else "unreported"


def _where(uri):
    if uri == "/":
        return "root"
    if OPAQUE_PATH.fullmatch(uri):
        return "opaque object path"
    return "path with query" if "?" in uri else "path"


def transaction_review(event, record, kind):
    """Fields describe the actual row. Object and transaction identifiers are pseudonymized in text."""
    if event.source != "zeek" or kind not in {"http", "files", "conn", "ssl", "dns"}:
        return None, ()
    f = event.fields
    sensor = observer(event, record)
    uid = scalar(record.get("uid")) or scalar(record.get("conn_uids"))
    if (
        kind == "files"
        and "uid" in record
        and "conn_uids" in record
        and (not scalar(record.get("uid")) or scalar(record.get("uid")) != scalar(record.get("conn_uids")))
    ):
        uid = ""
    connection = " conn#" + _tag(uid) if uid else ""
    keys = ()
    if kind in {"http", "files"}:
        obj = scalar(record.get("resp_fuids") if kind == "http" else record.get("fuid"))
        if obj and uid and not (kind == "files" and f.get("is_orig") not in {"f", "false"}):
            # Require both IDs for a response. Different requests can share one TCP connection.
            source = sensor[0] + "\x1f" + sensor[1] if sensor[1] else sensor[0]
            keys = (("zeek-file-response", source, obj, uid),)
        file_id = " file#" + _tag(obj) if obj else ""
        if kind == "http":
            method = f.get("method", "").upper()
            method = (
                method
                if method
                in {
                    "GET",
                    "POST",
                    "HEAD",
                    "PUT",
                    "CONNECT",
                    "OPTIONS",
                    "PATCH",
                    "DELETE",
                }
                else "?"
            )
            status = _integer(f.get("status_code", ""))
            host = f.get("host", "")
            if host and host != "-":
                host_kind = "IP" if host.partition(":")[0] == event.dst_ip else "name"
                authority = f"{host_kind}#{_tag(host[:255])}"
            else:
                authority = "unreported host"
            action = (
                "own public IP lookup" if _own_address(host, f.get("uri", "")) else _where(f.get("uri", ""))
            )
            return (
                (
                    f"HTTP {method} {authority} {action}, {_client(f.get('user_agent', ''))}",
                    (
                        f"status={status or '?'} MIME={_mime(record.get('resp_mime_types'))} "
                        f"bytes={_integer(f.get('response_body_len', ''))}{connection}{file_id}"
                    ),
                ),
                keys,
            )
        direction = (
            "response"
            if f.get("is_orig") in {"f", "false"}
            else "request"
            if f.get("is_orig") in {"t", "true"}
            else "unknown"
        )
        return (
            (
                (
                    f"{f.get('source', '').upper() if f.get('source') in {'http', 'ssl', 'ftp', 'smtp', 'smb'} else 'File'} {direction} "
                    f"MIME={_mime(record.get('mime_type'))}"
                ),
                f"seen={_integer(f.get('seen_bytes', ''))} missing={_integer(f.get('missing_bytes', ''))}{connection}{file_id}",
            ),
            keys,
        )
    if kind == "conn":
        proto = f.get("proto", "")
        state = f.get("conn_state", "")
        peers = []
        for ip in (event.src_ip, event.dst_ip):
            try:
                addr = ip_address(ip)
            except ValueError:
                peers.append("?")
            else:
                peers.append(("private" if addr.is_private else "external") + "#" + _tag(str(addr)))
        return (
            (
                (
                    f"{proto.upper() if proto in {'tcp', 'udp', 'icmp'} else 'flow'} "
                    f"{peers[0]}:{_integer(f.get('id.orig_p',''))} to {peers[1]} "
                    f"port={_integer(f.get('id.resp_p', ''))} state={state if re.fullmatch(r'[a-z0-9]{1,4}', state) else '?'}"
                ),
                (
                    f"bytes out={_integer(f.get('orig_bytes', ''))} in={_integer(f.get('resp_bytes', ''))} "
                    f"pkts={_integer(f.get('orig_pkts', ''))}/{_integer(f.get('resp_pkts', ''))} "
                    f"seconds={_seconds(f.get('duration', ''))}{connection}"
                ),
            ),
            (),
        )
    if kind == "ssl":
        sni = f.get("server_name", "")
        return (
            (
                "TLS negotiation",
                "SNI="
                + ("name#" + _tag(sni) if HOST.fullmatch(sni) else "unreported")
                + " established="
                + ("yes" if f.get("established") in {"true", "t"} else "unconfirmed")
                + connection,
            ),
            (),
        )
    query = f.get("query", "")
    return (
        (
            "DNS lookup",
            "qname=" + ("name#" + _tag(query) if HOST.fullmatch(query) else "unreported") + connection,
        ),
        (),
    )


@lru_cache(maxsize=2048)
def _public(value):
    try:
        addr = ip_address(value)
        return addr.is_global and not addr.is_multicast
    except ValueError:
        return False


@dataclass(slots=True)
class Web:
    row: object
    route: tuple
    uid: str
    fuid: str
    size: int
    mime: str
    user_agent_tag: str


class TransactionCollector:
    def __init__(self):
        self.files = {}
        self.uses = defaultdict(int)
        self.archive = defaultdict(list)
        self.executable = defaultdict(list)
        self.callback = defaultdict(list)
        self.ip_query = defaultdict(list)
        self.socket = defaultdict(list)
        self.tls = set()

    @staticmethod
    def _add(index, key, value):
        if key not in index and len(index) >= MAX_KEYS:
            return
        if len(index[key]) <= MAX_PER_CLIENT:
            index[key].append(value)

    def feed(self, row, event, record):
        kind = row.kind
        if event.source != "zeek" or kind not in {"files", "http", "conn", "ssl"} or row.timestamp is None:
            return
        f = event.fields
        if kind == "ssl":
            if (
                len(self.tls) < MAX_KEYS
                and f.get("established") in {"t", "true"}
                and HOST.fullmatch(f.get("server_name", ""))
                and (uid := scalar(record.get("uid")))
            ):
                self.tls.add(
                    (
                        observer(event, record),
                        uid,
                        event.src_ip,
                        f.get("id.orig_p"),
                        event.dst_ip,
                        f.get("id.resp_p"),
                    )
                )
            return
        if kind == "conn":
            # Aggregate packet counts describe a sustained acknowledged upload. They do
            # not establish a callback protocol or individual packet intervals.
            if (
                f.get("conn_state") not in {"s1", "sf"}
                or f.get("proto") != "tcp"
                or f.get("service", "") not in {"", "-"}
                or f.get("missed_bytes") != "0"
                or f.get("resp_bytes") != "0"
                or not _public(event.dst_ip)
            ):
                return
            port = _integer(f.get("id.resp_p", ""))
            a = _integer(f.get("orig_pkts", ""))
            b = _integer(f.get("resp_pkts", ""))
            size = _integer(f.get("orig_bytes", ""))
            hist = record.get("history", "")
            seconds = _seconds(f.get("duration", ""))
            if (
                port
                and 1024 <= port <= 65535
                and a
                and b
                and size
                and a >= 80
                and 0.9 <= b / a <= 1.1
                and size >= 4096
                and 12 <= size / a <= 320
                and seconds
                and 120 <= seconds <= 3600
                and 0.4 <= seconds / a <= 10
                and isinstance(hist, str)
                and hist.startswith("Sh")
                and set("ADa") <= set(hist) <= set("ShADaFfTt")
                and scalar(record.get("uid"))
            ):
                sensor = observer(event, record)
                self._add(
                    self.socket,
                    (sensor, event.src_ip),
                    (
                        row,
                        (
                            sensor,
                            scalar(record.get("uid")),
                            event.src_ip,
                            f.get("id.orig_p"),
                            event.dst_ip,
                            f.get("id.resp_p"),
                        ),
                    ),
                )
            return
        sensor = observer(event, record)
        if kind == "files":
            fuid = scalar(record.get("fuid"))
            if not fuid:
                return
            key = sensor, fuid
            if key in self.files:
                self.files[key] = None
                return
            if len(self.files) >= MAX_KEYS:
                return
            self.files[key] = None
            mime = _mime(record.get("mime_type"))
            if mime not in ARCHIVE | PE or f.get("source") != "http":
                return
            seen = _integer(f.get("seen_bytes", ""))
            total = f.get("total_bytes")
            obj = None
            if (
                f.get("is_orig") in {"false", "f"}
                and f.get("depth") == "0"
                and f.get("timedout") in {"false", "f"}
                and f.get("overflow_bytes") == "0"
                and f.get("missing_bytes") == "0"
                and seen
                and total in {None, "-", "", str(seen)}
            ):
                obj = _file_response(row, f, record, seen)
            duration = _seconds(f.get("duration", 0))
            if obj and duration is not None and duration <= 300:
                self.files[key] = (obj, mime, row.timestamp + duration)
            return
        fuid = scalar(record.get("resp_fuids"))
        ids = record.get("resp_fuids", ())
        if isinstance(ids, str):
            ids = [ids]
        if isinstance(ids, (list, tuple)):
            for fid in ids:
                if (
                    isinstance(fid, str)
                    and scalar(fid)
                    and ((sensor, fid) in self.uses or len(self.uses) < MAX_KEYS)
                ):
                    self.uses[sensor, fid] += 1
        if f.get("method") != "get" or f.get("status_code") != "200" or f.get("request_body_len") != "0":
            return
        uid = scalar(record.get("uid"))
        size = _integer(f.get("response_body_len", ""))
        if not uid or not size or not _public(event.dst_ip) or not event.src_ip:
            return
        origin, dest = f.get("id.orig_p", ""), f.get("id.resp_p", "")
        if not all(1 <= (_integer(v) or 0) <= 65535 for v in (origin, dest)):
            return
        key = (sensor, event.src_ip)
        route = (sensor, event.src_ip, origin, event.dst_ip, dest)
        host, uri = f.get("host", ""), f.get("uri", "")
        mime = _mime(record.get("resp_mime_types"))
        agent = _client(f.get("user_agent", ""))
        web = Web(row, route, uid, fuid, size, mime, _tag(f.get("user_agent", "")))
        if _own_address(host, uri) and 4 <= size <= 2048 and mime in JSON | {"text/plain"}:
            self._add(self.ip_query, key, web)
        if mime in ARCHIVE and agent == "browser" and HOST.fullmatch(host) and size >= 16384 and fuid:
            self._add(self.archive, key, web)
        if host not in {event.dst_ip, event.dst_ip + ":" + dest}:
            return
        if agent == "BITS" and mime in PE and fuid and OPAQUE_PATH.fullmatch(uri) and size >= 8192:
            self._add(self.executable, key, web)
        if (
            agent == "browser"
            and uri == "/"
            and size <= 256
            and mime in {"unreported", "application/octet-stream", "text/plain"}
        ):
            self._add(self.callback, key, web)

    def _object(self, web):
        sensor, client, sport, server, dport = web.route
        found = self.files.get((sensor, web.fuid))
        if not found or self.uses.get((sensor, web.fuid)) != 1:
            return None
        obj, mime, end = found
        if (
            not obj
            or mime != web.mime
            or obj.uid != web.uid
            or (obj.client, obj.server, obj.size) != (client, server, web.size)
            or obj.ports is not None
            and obj.ports != (sport, dport)
            or not 0 <= obj.row.timestamp - web.row.timestamp <= 30
        ):
            return None
        return obj.row, end

    def apply(self):
        for key, downloads in self.executable.items():
            # Do not transfer suspicion to an arbitrary document or routine connection
            # when several uploads, downloads, or callbacks fit the same observations.
            if (
                not self.archive.get(key)
                or not self.callback.get(key)
                or len(downloads) > 128
                or max(len(self.archive[key]), len(self.callback[key])) > MAX_PER_CLIENT
            ):
                continue
            archives = [(x, file) for x in self.archive[key] if (file := self._object(x))]
            for web in downloads:
                binary = self._object(web)
                if not binary:
                    continue
                before = [
                    (arc, f)
                    for arc, f in archives
                    if arc.route[3] != web.route[3]
                    and arc.uid != web.uid
                    and f[1] <= web.row.timestamp
                    and 0 < web.row.timestamp - arc.row.timestamp <= 180
                ]
                after = [
                    cb
                    for cb in self.callback[key]
                    if cb.route[3:] == web.route[3:]
                    and cb.uid != web.uid
                    and binary[1] <= cb.row.timestamp
                    and 0 < cb.row.timestamp - web.row.timestamp <= 180
                ]
                if len(before) != 1 or len(after) != 1:
                    continue
                arc, archive_file = before[0]
                if after[0].user_agent_tag == arc.user_agent_tag:
                    continue
                for row in (arc.row, archive_file[0]):
                    row.corroborated_signals.append(
                        (
                            "",
                            83,
                            "browser-archive-before-verified-bits-transfer-and-contact",
                        )
                    )
                for row in (web.row, binary[0], after[0].row):
                    row.corroborated_signals.append(
                        ("TA0011", 87, "verified-bits-executable-transfer-and-followup")
                    )
        for key, lookups in self.ip_query.items():
            sockets = self.socket.get(key, ())
            if len(sockets) > MAX_PER_CLIENT or len(lookups) > MAX_PER_CLIENT:
                continue
            for web in lookups:
                peers = [
                    row
                    for row, socket in sockets
                    if socket not in self.tls
                    and socket[4] != web.route[3]
                    and 0 <= web.row.timestamp - row.timestamp <= 5
                ]
                if len(peers) != 1:
                    continue
                if sum(0 <= x.row.timestamp - peers[0].timestamp <= 5 for x in lookups) != 1:
                    continue
                web.row.corroborated_signals.append(
                    (
                        "TA0007",
                        82,
                        "public-address-discovery-at-start-of-sustained-upload",
                    )
                )
                peers[0].corroborated_signals.append(
                    ("", 77, "sustained-upload-accompanying-public-address-discovery")
                )

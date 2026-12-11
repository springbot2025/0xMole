"""Link executable HTTP responses to file objects, transports and independently verified discovery."""
from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address
import re

from .connection_context import _integer, _seconds
from .network_multiservice import observer


TRANSFER = ('TA0011', 84, 'multiarchitecture-ingress-tool-transfer-with-verified-scanning')
EXECUTABLE = {'application/x-executable', 'application/x-elf', 'application/vnd.microsoft.portable-executable'}
VARIANT = re.compile(r'(/[a-z0-9_./-]{1,180}?)[._-]([a-z0-9]{2,12}(?:_[a-z0-9]{1,4})?)\Z', re.I)
ARCHITECTURES = {
    'x86': re.compile(r'x86(?:_64)?|i[3-6]86|amd64'),
    'arm': re.compile(r'arm(?:v?[4-9])?(?:l|hf|64)?|aarch64'),
    'mips': re.compile(r'mips(?:el|le|64(?:el|le)?)?'),
    'powerpc': re.compile(r'(?:ppc|powerpc)(?:64(?:le)?)?'),
    'sparc': re.compile(r'sparc(?:64)?'),
    'riscv': re.compile(r'riscv(?:32|64)?'),
    's390': re.compile(r's390x?'),
    'm68k': re.compile(r'm68k'),
    'sh': re.compile(r'sh[2-4]'),
}


def scalar(value):
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    return value if (isinstance(value, str) and value.casefold() not in {'-', 'null'}
                     and re.fullmatch(r'[a-zA-Z0-9_.:-]{1,96}', value)) else ''


def address(value):
    try:
        return ip_address(value)
    except ValueError:
        return None


@dataclass(slots=True)
class HttpObject:
    row: object
    route: tuple
    uid: str
    fuid: str
    stem: str
    variant: str
    client: str
    size: int


@dataclass(slots=True)
class FileObject:
    row: object
    uid: str
    server: str
    client: str
    size: int
    ports: tuple[str, str] | None


def _file_response(row, fields, record, size):
    """Read a single HTTP response's origin and destination from either Zeek files schema."""
    legacy = ('conn_uids', 'tx_hosts', 'rx_hosts')
    native = ('uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p')
    old = any(k in record for k in legacy)
    new = any(k in record for k in native)
    uid = sender = recipient = ''
    ports = None
    if old:
        uid, sender, recipient = (scalar(record.get(k)) for k in legacy)
        if not uid or not address(sender) or not address(recipient):
            return None
    if new:
        connection = scalar(record.get('uid'))
        client, server = fields.get('id.orig_h', ''), fields.get('id.resp_h', '')
        ports = fields.get('id.orig_p', ''), fields.get('id.resp_p', '')
        if (not connection or not address(client) or not address(server)
                or not all(1 <= (_integer(port) or 0) <= 65535 for port in ports)):
            return None
        if old and (uid, sender, recipient) != (connection, server, client):
            return None
        uid, sender, recipient = connection, server, client
    return FileObject(row, uid, sender, recipient, size, ports) if uid else None


class NetworkToolTransfers:
    def __init__(self):
        self.http = []
        self.files = defaultdict(list)
        self.connections = defaultdict(list)
        self.connection_ids = defaultdict(set)
        self.http_file_ids = defaultdict(int)
        self.unanswered = defaultdict(list)

    def feed(self, row, event, record):
        kind = row.kind
        if (event.source != 'zeek' or kind not in {'conn','http','files'} or row.timestamp is None):
            return
        fields = event.fields
        if kind == 'conn' and fields.get('service') != 'http':
            return
        sensor = observer(event, record)
        if kind == 'files':
            fuid = scalar(record.get('fuid'))
            if not fuid:
                return
            # Record ambiguous uses of a file ID even if one duplicate fails the content checks.
            obj = None
            size = _integer(fields.get('total_bytes', ''))
            seen = _integer(fields.get('seen_bytes', ''))
            lost = _integer(fields.get('missing_bytes', ''))
            if (fields.get('source') == 'http' and fields.get('is_orig') in {'f','false'}
                    and fields.get('depth') == '0' and fields.get('mime_type') in EXECUTABLE
                    and fields.get('timedout') in {'f','false'} and fields.get('overflow_bytes') == '0'
                    and size and seen and lost is not None and seen+lost == size and seen >= max(4096,size/2)):
                obj = _file_response(row, fields, record, size)
            self.files[(sensor,fuid)].append(obj)
            return
        route = (sensor, event.src_ip, fields.get('id.orig_p'), event.dst_ip, fields.get('id.resp_p'))
        if not all(route) or not all(1 <= (_integer(p) or 0) <= 65535 for p in (route[2],route[4])):
            return
        if kind == 'conn':
            uid = scalar(record.get('uid'))
            if fields.get('proto') != 'tcp' or not uid:
                return
            self.connection_ids[(sensor,uid)].add(route)
            duration = _seconds(fields.get('duration',''))
            size = _integer(fields.get('resp_bytes',''))
            history = record.get('history')
            if (duration and duration <= 300 and size and fields.get('conn_state') in {'sf','rsto','rstr'}
                    and isinstance(history,str) and set('ShDd') <= set(history) <= set('SsHhAaDdFfRrTtGg')
                    and history.index('S') < history.index('h') < min(history.index('D'),history.index('d'))):
                self.connections[route].append((row, row.timestamp+duration, size))
            return
        uri = record.get('uri', '')
        variant = VARIANT.fullmatch(uri) if isinstance(uri,str) else None
        uid, fuid = scalar(record.get('uid')), scalar(record.get('resp_fuids'))
        if fuid:
            self.http_file_ids[(sensor,fuid)] += 1
        size = _integer(fields.get('response_body_len',''))
        if (not variant or not uid or fields.get('method') != 'get'
                or fields.get('request_body_len') != '0' or '..' in uri):
            return
        server = address(event.dst_ip)
        if not server or not server.is_global or server.is_multicast or fields.get('host') not in {
                str(server), str(server)+':'+route[-1], '['+str(server)+']', '['+str(server)+']:'+route[-1]}:
            return
        client = fields.get('user_agent','').partition('/')[0]
        if client not in {'wget','curl'}:
            return
        stem, suffix = variant[1], variant[2].lower()
        if (fields.get('status_code', '') in {'', '-'} and size == 0
                and record.get('resp_fuids') in (None, '', '-', []) and
                record.get('resp_mime_types') in (None, '', '-', [])):
            # A second client can corroborate the requested variant even when capture
            # stopped at the GET. This row can never become a download witness.
            self.unanswered[(sensor, event.src_ip, event.dst_ip, route[-1], stem, suffix)].append(
                (row.timestamp, client, uid, route))
        elif (fields.get('status_code') == '200' and fuid and size
                and scalar_mime(record.get('resp_mime_types')) in EXECUTABLE):
            self.http.append(HttpObject(row,route,uid,fuid,stem,suffix,client,size))

    def apply(self, sweeps):
        if not sweeps or not self.files:
            return
        by_family = defaultdict(list)
        for item in self.http:
            sensor, client, _, server, port = item.route
            times = sweeps.get((sensor, client), ())
            if not any(0 <= start-item.row.timestamp <= 300 for start in times):
                continue
            objects = self.files[(sensor,item.fuid)]
            if (self.http_file_ids[(sensor,item.fuid)] != 1 or len(objects) != 1 or not (f := objects[0])
                    or self.connection_ids.get((sensor,item.uid), {item.route}) != {item.route}):
                continue
            if ((f.uid, f.client, f.server, f.size) != (item.uid, client, server, item.size)
                    or f.ports is not None and f.ports != (item.route[2], port)
                    or not 0 <= f.row.timestamp-item.row.timestamp <= 30):
                continue
            # A second Zeek run on the same capture can generate different UIDs. Require unique
            # containment of both application timestamps, exact endpoint directions and coherent bytes.
            conn = [(r,size) for r,end,size in self.connections[item.route]
                    if r.timestamp <= item.row.timestamp <= f.row.timestamp <= end]
            if len(conn) == 1 and 0 < conn[0][1]-item.size <= 65536:
                by_family[(sensor,client,server,port,item.stem)].append((item,f.row,conn[0][0]))
        for family, observations in by_family.items():
            sensor, client, *_ = family
            observations.sort(key=lambda x:x[0].row.timestamp)
            stamps = [x[0].row.timestamp for x in observations]
            marked = set()
            for start in sweeps[(sensor,client)]:
                block = observations[bisect_left(stamps,start-300):bisect_left(stamps,start)]
                versions = defaultdict(list)
                for item, file_row, connection in block:
                    versions[(item.variant, item.size)].append((item, file_row, connection))
                pairs = []
                cpus = set()
                partial = []
                for (variant, _), rows in versions.items():
                    if len(rows) == 1:
                        item = rows[0][0]
                        attempts = [retry for stamp, other_client, other_uid, retry in self.unanswered.get(
                            (*family, variant), ())
                            if item.row.timestamp <= stamp <= min(start, item.row.timestamp + 30)
                            and other_client != item.client and other_uid != item.uid and retry[2] != item.route[2]
                            and self.connection_ids.get((sensor,other_uid),{retry}) == {retry}]
                        if len(attempts) == 1:
                            partial.append((variant, rows[0]))
                        continue
                    if (len(rows) != 2 or {r[0].client for r in rows} != {'curl','wget'}
                            or rows[1][0].row.timestamp-rows[0][0].row.timestamp > 30
                            or len({r[0].uid for r in rows}) != 2 or len({r[0].fuid for r in rows}) != 2
                            or rows[0][2].ident == rows[1][2].ident):
                        continue
                    pairs.extend(rows)
                    cpus.update(name for name, pattern in ARCHITECTURES.items() if pattern.fullmatch(variant))
                if len(cpus) >= 2:
                    for variant, completed in partial:
                        cpu = next((k for k, pattern in ARCHITECTURES.items() if pattern.fullmatch(variant)), '')
                        if cpu:
                            cpus.add(cpu)
                            pairs.append(completed)
                if len(cpus) < 3:
                    continue
                for item, file_row, connection in pairs:
                    for witness in (item.row, file_row, connection):
                        if witness.ident not in marked:
                            marked.add(witness.ident)
                            witness.corroborated_signals.append(TRANSFER)


def scalar_mime(value):
    if isinstance(value,list) and len(value) == 1:
        value = value[0]
    return value.casefold() if isinstance(value,str) else ''

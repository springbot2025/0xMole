"""Correlate browser redirect, referred page and redundant complete PE deliveries."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import blake2s
from urllib.parse import urljoin, urlsplit
import re

from .connection_context import _integer
from .network_multiservice import observer
from .network_tool_transfers import scalar
from .network_transaction_context import PE, Web, _client, _mime


DNS_NAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")
EXE_NAME = re.compile(r"[^\\/:\x00-\x1f<>?*|\x22]{1,128}\.exe", re.I)
REDIRECT = {301, 302, 303, 307, 308}
ENTRY = ("TA0001", 84, "browser-entry-with-referred-redirect-and-complete-pe-deliveries")
DOWNLOAD = ("TA0011", 88, "repeated-complete-browser-pe-transfer-after-cross-site-redirect")
EXPOSURE = ("", 78, "same-observed-entry-url-and-browser-redirect-as-confirmed-delivery")


def _digest(s):
    return blake2s(s.encode("utf-8"), digest_size=12).digest()


def _resource(url):
    if (
        not isinstance(url, str)
        or len(url) > 2048
        or any(c in url for c in ("\r", "\n", "\t", "\\", "#"))
    ):
        return None
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.username is not None
        or not DNS_NAME.fullmatch(host)
    ):
        return None
    authority = (parsed.scheme, host, port or (80 if parsed.scheme == "http" else 443))
    path = parsed.path or "/"
    return authority, _digest(path), _digest(path + "?" + parsed.query)


@dataclass(slots=True)
class Request:
    row: object
    actor: tuple
    route: tuple
    uid: str
    depth: int
    url: tuple
    ref: tuple | None
    location: tuple | None
    size: int
    file: Web | None
    name: str
    html: bool


class BrowserDownloads:
    def __init__(self):
        self.pages = defaultdict(list)
        self.depths = defaultdict(list)
        self.redirects = []
        self.binaries = defaultdict(list)
        self.full = False

    def feed(self, row, event, record):
        if event.source != "zeek" or row.kind != "http" or row.timestamp is None or self.full:
            return
        f = event.fields
        if (
            f.get("method") != "get"
            or f.get("request_body_len") != "0"
            or _client(f.get("user_agent", "")) != "browser"
        ):
            return
        code = _integer(f.get("status_code", ""))
        mime = _mime(record.get("resp_mime_types"))
        size = _integer(f.get("response_body_len", ""))
        redirect = code in REDIRECT
        if not redirect and not (code == 200 and size and (mime == "text/html" or mime in PE)):
            return
        host = record.get("host")
        uri = record.get("uri")
        if (
            not isinstance(host, str)
            or not isinstance(uri, str)
            or not uri.startswith("/")
            or uri.startswith("//")
        ):
            return
        # Zeek http.log stores the HTTP Host (and optional port) and origin-form
        # request target. Keep path and query case-sensitive even on Windows clients.
        urltext = "http://" + host + uri
        url = _resource(urltext)
        if not url:
            return
        ref = _resource(record.get("referrer"))
        location = None
        if record.get("location"):
            loc = record["location"]
            if not isinstance(loc, str) or not (location := _resource(urljoin(urltext, loc))):
                return
        uid = scalar(record.get("uid"))
        depth = _integer(f.get("trans_depth", ""))
        orig, resp = f.get("id.orig_p", ""), f.get("id.resp_p", "")
        if not uid or not depth or not all(1 <= (_integer(p) or 0) <= 65535 for p in (orig, resp)):
            return
        sensor = observer(event, record)
        ua = record.get("user_agent")
        if not isinstance(ua, str) or len(ua) > 1024:
            return
        actor = (sensor, event.src_ip, _digest(ua))
        route = (sensor, event.src_ip, orig, event.dst_ip, resp)
        if not event.src_ip or not event.dst_ip:
            return
        file = None
        name = ""
        if mime in PE:
            names = record.get("resp_filenames")
            if (
                not isinstance(names, list)
                or len(names) != 1
                or not isinstance(names[0], str)
                or not EXE_NAME.fullmatch(names[0])
            ):
                return
            fuid = scalar(record.get("resp_fuids"))
            if not ref or not fuid or size < 1024 or ref[0] != url[0]:
                return
            name = names[0].casefold()
            file = Web(row, route, uid, fuid, size, mime, "")
        req = Request(
            row,
            actor,
            route,
            uid,
            depth,
            url,
            ref,
            location,
            size or 0,
            file,
            name,
            not redirect and not file,
        )
        flow = (actor, route, uid)
        table = self.depths[(flow, depth)]
        if len(table) < 2:
            table.append(req)
        if redirect:
            if ref and ref[0][1].split(".")[-2:] != url[0][1].split(".")[-2:]:
                self.redirects.append(req)
        elif file:
            binaries = self.binaries[flow]
            if len(binaries) <= 32:
                binaries.append(req)
        else:
            table = self.pages[actor, url]
            if len(table) <= 128:
                table.append(req)
        # On a saturated sensor, fail closed rather than silently losing ambiguous
        # duplicate responses inside an otherwise convincing path.
        if len(self.depths) > 32768 or len(self.redirects) > 16384:
            self.full = True
            self.depths.clear()
            self.redirects.clear()
            self.binaries.clear()
            self.pages.clear()

    def _chains(self):
        for redirect in self.redirects:
            flow = (redirect.actor, redirect.route, redirect.uid)
            following = self.depths.get((flow, redirect.depth + 1), ())
            if len(self.depths[flow, redirect.depth]) != 1 or len(following) != 1:
                continue
            page = following[0]
            if (
                not page.html
                or page.url[0] != redirect.url[0]
                or page.ref != redirect.ref
                or redirect.location is not None
                and redirect.location != page.url
                or not 0 <= page.row.timestamp - redirect.row.timestamp <= 10
            ):
                continue
            entries = [
                v
                for v in self.pages.get((redirect.actor, redirect.ref), ())
                if 0 <= redirect.row.timestamp - v.row.timestamp <= 20
            ]
            if len(entries) == 1:
                yield entries[0], redirect, page, flow

    def _redundant_files(self, page, flow, collector):
        files = self.binaries.get(flow, ())
        if len(files) > 32:
            return []
        bundles = defaultdict(list)
        for req in files:
            if (
                req.ref != page.url
                or req.url[0] != page.url[0]
                or not 1 <= req.depth - page.depth <= 4
                or not 0 <= req.row.timestamp - page.row.timestamp <= 15
                or len(self.depths[flow, req.depth]) != 1
            ):
                continue
            match = collector._object(req.file)
            if match:
                bundles[req.url, req.name, req.size].append((req, match[0]))
        hits = []
        for bundle in bundles.values():
            bundle.sort(key=lambda b: b[0].depth)
            if (
                2 <= len(bundle) <= 4
                and len({x.file.fuid for x, _ in bundle}) == len(bundle)
                and all(
                    b.depth == a.depth + 1 and 0 <= b.row.timestamp - a.row.timestamp <= 3
                    for (a, _), (b, _) in zip(bundle, bundle[1:])
                )
            ):
                hits.append(bundle)
        return hits[0] if len(hits) == 1 else []

    def apply(self, collector):
        if self.full or not self.binaries:
            return
        families = defaultdict(list)
        for entry, redirect, page, flow in self._chains():
            # Different clients and independent entry sites must converge on the
            # same destination service and the same redirect and landing paths.
            sig = (redirect.actor[0], redirect.route[-2:], redirect.url[:2], page.url[:2])
            families[sig].append((entry, redirect, page, flow))
        confirmed_visits = defaultdict(list)
        for family in families.values():
            if len(family) > 128:
                continue
            verified = []
            for entry, redirect, page, flow in family:
                if not any(
                    e.url[0][1].split(".")[-2:] != entry.url[0][1].split(".")[-2:]
                    and r.actor[1] != redirect.actor[1]
                    and abs(r.row.timestamp - redirect.row.timestamp) <= 300
                    for e, r, _, _ in family
                ):
                    continue
                pairs = self._redundant_files(page, flow, collector)
                if not pairs:
                    continue
                verified.append((entry, redirect, page))
                confirmed_visits[
                    redirect.actor, entry.url, entry.size, redirect.url, redirect.route[-2:]
                ].append((redirect, page))
                for req in (entry, redirect, page):
                    req.row.corroborated_signals.append(ENTRY)
                for req, file in pairs:
                    req.row.corroborated_signals.append(DOWNLOAD)
                    file.corroborated_signals.append(DOWNLOAD)
            for entry, redirect, page, _ in family:
                if any(redirect is v[1] for v in verified):
                    continue
                if page.row.review_activity and any(
                    abs(redirect.row.timestamp - b.row.timestamp) <= 300 for _, b, _ in verified
                ):
                    for req, role, note in (
                        (
                            entry,
                            "referred-entry",
                            "This client's successful HTML URL exactly matches the later cross-site request's Referer.",
                        ),
                        (
                            redirect,
                            "cross-site-redirect",
                            "The next transaction on this TCP connection shares the original Referer and returns HTML.",
                        ),
                        (
                            page,
                            "redirected-page",
                            "A different client fetched two complete PE responses after this service's redirect and landing paths. This client has no verified PE response here.",
                        ),
                    ):
                        if not req.row.review_group:
                            req.row.review_group = ("referenced-browser-delivery", redirect.row.ident)
                            req.row.review_role = role
                            req.row.review_note = note
                    if page.row.review_group == ("referenced-browser-delivery", redirect.row.ident):
                        page.row.review_signals.append(
                            ("", 62, "related-browser-navigation-requires-transaction-review")
                        )
                if any(
                    a.url == entry.url
                    and a.size == entry.size
                    and b.url == redirect.url
                    and c.url == page.url
                    and abs(b.row.timestamp - redirect.row.timestamp) <= 300
                    and b.actor[1] != redirect.actor[1]
                    for a, b, c in verified
                ):
                    for req in (entry, redirect):
                        req.row.corroborated_signals.append(EXPOSURE)
        # A repeat encounter by the same workstation and user agent can show
        # the exact same referring page and redirect even when the next response
        # is absent or different. It establishes a visit, not file delivery.
        for redirect in self.redirects:
            flow = (redirect.actor, redirect.route, redirect.uid)
            if len(self.depths[flow, redirect.depth]) != 1:
                continue
            entries = [
                v
                for v in self.pages.get((redirect.actor, redirect.ref), ())
                if 0 <= redirect.row.timestamp - v.row.timestamp <= 20
            ]
            if len(entries) != 1:
                continue
            entry = entries[0]
            key = (redirect.actor, entry.url, entry.size, redirect.url, redirect.route[-2:])
            if any(
                v.uid != redirect.uid
                and 0 < redirect.row.timestamp - v.row.timestamp <= 300
                and (redirect.location is None or redirect.location == page.url)
                for v, page in confirmed_visits.get(key, ())
            ):
                for req in (entry, redirect):
                    if not req.row.corroborated_signals:
                        req.row.corroborated_signals.append(EXPOSURE)

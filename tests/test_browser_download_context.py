import copy
import unittest

from oxmole.browser_download_context import BrowserDownloads
from oxmole.detection import Observation, _kind
from oxmole.event import normalize
from oxmole.network_transaction_context import TransactionCollector, transaction_review


T = 1_720_001_000
PE = "application/x-dosexec"


def campaign():
    records = {}
    for n, origin in [(1, "publication.example"), (2, "intranet.invalid")]:
        user = "Mozilla/5.0 unit-browser"
        addr = f"192.0.2.{n}"
        server = "198.51.100.9"
        prefix = "a" if n == 1 else "b"
        base = {
            "_source_path": "data/s/http.json",
            "user_agent": user,
            "id.orig_h": addr,
            "id.orig_p": 52000 + n,
            "id.resp_p": 80,
            "id.resp_h": server,
            "request_body_len": 0,
            "method": "GET",
            "status_code": 200,
            "response_body_len": 5200,
        }
        off = T + n * 30
        start = "/welcome?Site=A"
        landing = "/reader.aspx?Ticket=Az"
        anchor = "http://" + origin + start
        target = "cdn.example.org"

        def add(k, delta, depth, domain, path, uid, **vals):
            row = dict(base, ts=off + delta, host=domain, uri=path, uid=uid, trans_depth=depth, **vals)
            records[prefix + k] = row
            return row

        add("entry", 0, 1, origin, start, "Entry" + prefix, resp_mime_types=["text/html"])
        add(
            "redirect",
            1,
            1,
            target,
            "/view?Format=B",
            "Flow" + prefix,
            referrer=anchor,
            location=landing,
            status_code=302,
            response_body_len=0,
        )
        add(
            "page",
            1.1,
            2,
            target,
            landing,
            "Flow" + prefix,
            referrer=anchor,
            resp_mime_types=["text/html"],
        )
        if n == 2:
            continue
        for j in (1, 2):
            fuid = "File" + str(j)
            row = add(
                "pe" + str(j),
                2 + 0.2 * j,
                2 + j,
                target,
                "/fetch?id=M3",
                "Flow" + prefix,
                referrer="http://" + target + landing,
                resp_fuids=[fuid],
                resp_filenames=["viewer.exe"],
                resp_mime_types=[PE],
                response_body_len=8500,
            )
            records["f" + str(j)] = {k: v for k, v in row.items() if k.startswith("id.") or k == "uid"}
            records["f" + str(j)].update(
                _source_path="data/s/files.json",
                ts=row["ts"] + 0.01,
                seen_bytes=8500,
                missing_bytes=0,
                overflow_bytes=0,
                source="HTTP",
                is_orig=False,
                depth=0,
                duration=0.1,
                mime_type=PE,
                fuid=fuid,
                timedout=False,
            )
    return records


def detect(records, review=False):
    resolver = TransactionCollector()
    browser = BrowserDownloads()
    rows = {}
    for ident, record in reversed(list(records.items())):
        evt = normalize(record)
        kind = _kind(evt)
        row = Observation(ident, evt.timestamp, evt.source, evt.host, kind, ("", ""), (), (), [])
        if review:
            row.review_activity, _ = transaction_review(evt, record, kind)
        resolver.feed(row, evt, record)
        browser.feed(row, evt, record)
        rows[ident] = row
    browser.apply(resolver)
    return rows


class BrowserDownloadsTest(unittest.TestCase):
    def test_two_independently_observed_entry_sites(self):
        rows = detect(campaign(), True)
        self.assertEqual(
            {k for k, r in rows.items() if r.corroborated_signals},
            {"aentry", "aredirect", "apage", "ape1", "ape2", "f1", "f2"},
        )
        self.assertEqual(rows["ape1"].corroborated_signals[0][0], "TA0011")
        self.assertTrue(rows["bpage"].review_signals)
        self.assertFalse(rows["bpage"].corroborated_signals)
        self.assertFalse(rows["apage"].review_note)

    def test_rows_with_missing_or_contradictory_witnesses(self):
        changes = (
            ("f1", "missing_bytes", 7),
            ("f2", "overflow_bytes", 1),
            ("f2", "is_orig", True),
            ("f1", "fuid", "file1"),
            ("f1", "seen_bytes", 8400),
            ("f1", "uid", "Flowother"),
            ("f1", "id.resp_p", 8080),
            ("ape2", "resp_fuids", ["File1"]),
            ("ape2", "status_code", 206),
            ("ape2", "resp_filenames", ["other.exe"]),
            ("ape2", "trans_depth", 5),
            ("ape2", "ts", T + 60),
            ("ape2", "_source_path", "data/other/http.json"),
            ("ape2", "id.orig_p", 53000),
            ("aredirect", "location", "/other/path"),
            ("apage", "referrer", "http://publication.example/welcome?Site=a"),
            ("ape1", "referrer", "http://cdn.example.org/reader.aspx?ticket=Az"),
            ("ape1", "uid", "Flowx"),
            ("apage", "id.resp_h", "198.51.100.30"),
            ("aentry", "resp_mime_types", ["image/png"]),
            ("ape2", "resp_mime_types", ["application/zip"]),
            ("bredirect", "ts", T + 991),
        )
        for label, field, value in changes:
            with self.subTest(row=label, field=field):
                records = campaign()
                records[label][field] = value
                self.assertFalse(any(r.corroborated_signals for r in detect(records).values()))

    def test_legitimate_single_download_concurrent_clients_and_retry(self):
        for absent in ("ape2", "bentry", "bredirect", "bpage", "f1"):
            with self.subTest(absent=absent):
                rows = campaign()
                del rows[absent]
                self.assertFalse(any(r.corroborated_signals for r in detect(rows).values()))
        rows = campaign()
        rows["duplicate"] = copy.deepcopy(rows["apage"])
        self.assertFalse(any(r.corroborated_signals for r in detect(rows).values()))
        rows = campaign()
        for k in ("bentry", "bredirect", "bpage"):
            rows[k]["id.orig_h"] = rows["aentry"]["id.orig_h"]
        self.assertFalse(any(r.corroborated_signals for r in detect(rows).values()))

    def test_repeat_requires_same_referrer_and_no_contradictory_location(self):
        rows = campaign()
        for k in ("entry", "redirect"):
            r = copy.deepcopy(rows["a" + k])
            r["ts"] += 45
            r["uid"] += "Repeat"
            rows["repeat" + k] = r
        observed = detect(rows)
        self.assertEqual(observed["repeatredirect"].corroborated_signals[0][0], "")
        rows["repeatredirect"]["location"] = "/new.txt"
        self.assertFalse(detect(rows)["repeatredirect"].corroborated_signals)

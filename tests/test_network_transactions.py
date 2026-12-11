import copy
import unittest

from oxmole.detection import collect, predict
from oxmole.event import normalize
from oxmole.network_transaction_context import transaction_review

T = 1_700_000_100
CLIENT = "192.168.44.11"


def web(t, uid, obj, host, server, uri, agent, mime, size):
    return {
        "_source_path": "data/lab/http.json",
        "ts": T + t,
        "uid": uid,
        "id.orig_h": CLIENT,
        "id.orig_p": 41000 + t,
        "id.resp_h": server,
        "id.resp_p": 80,
        "host": host,
        "uri": uri,
        "user_agent": agent,
        "method": "GET",
        "status_code": 200,
        "request_body_len": 0,
        "response_body_len": size,
        "resp_fuids": [obj],
        "resp_mime_types": [mime] if mime else [],
    }


def file(obj):
    r = {k: v for k, v in obj.items() if k.startswith("id.") or k == "uid"}
    r.update(
        {
            "_source_path": "data/lab/files.json",
            "ts": obj["ts"] + 0.2,
            "fuid": obj["resp_fuids"][0],
            "source": "HTTP",
            "depth": 0,
            "is_orig": False,
            "timedout": False,
            "seen_bytes": obj["response_body_len"],
            "missing_bytes": 0,
            "overflow_bytes": 0,
            "duration": 0.8,
            "mime_type": obj["resp_mime_types"][0],
        }
    )
    return r


def delivery():
    a = web(
        0,
        "C0",
        "F0",
        "portal.example.net",
        "8.7.6.5",
        "/download?private-token-2f",
        "Mozilla/5.0 BrowserA",
        "application/zip",
        200000,
    )
    x = web(
        30,
        "C1",
        "F1",
        "8.7.6.8",
        "8.7.6.8",
        "/pkgs/20b1ce7a701a332e7b81ca6377c2dc58",
        "Microsoft BITS/8.2",
        "application/x-dosexec",
        120000,
    )
    cb = web(50, "C2", "F2", "8.7.6.8", "8.7.6.8", "/", "Mozilla / 5.0 Tool B", "", 64)
    return {"zip": a, "binary": x, "contact": cb, "zfile": file(a), "bfile": file(x)}


def lookup():
    q = web(
        2,
        "Cq",
        "Fq",
        "api.ipify.org",
        "8.7.6.5",
        "/?format=json",
        "Mozilla/5.0 Test",
        "application/json",
        27,
    )
    r = {
        "_source_path": "data/lab/conn.json",
        "ts": T,
        "uid": "Ct",
        "id.orig_h": CLIENT,
        "id.orig_p": 42122,
        "id.resp_h": "7.8.9.2",
        "id.resp_p": 17777,
        "proto": "tcp",
        "conn_state": "S1",
        "missed_bytes": 0,
        "orig_bytes": 9200,
        "resp_bytes": 0,
        "orig_pkts": 98,
        "resp_pkts": 97,
        "history": "ShADa",
        "duration": 193.43,
    }
    return {"query": q, "upload": r}


def check(records):
    rows = collect(reversed(list(records.items())), True)
    ans = predict([r for r in rows if not r.review_only])
    return ans, {r.ident: r for r in rows}


class Transactions(unittest.TestCase):
    def test_three_observed_transactions_typed_ids_and_privacy(self):
        data = delivery()
        ans, rows = check(data)
        self.assertEqual(set(ans["physical_id_set"]), set(data))
        self.assertEqual(set(ans["ta_physical_ids"]["TA0011"]), {"binary", "contact", "bfile"})
        self.assertEqual(rows["zip"].review_keys, (("zeek-file-response", "data/lab", "F0", "C0"),))
        self.assertEqual(rows["zip"].review_keys, rows["zfile"].review_keys)
        view = str(rows["zip"].review_activity)
        for literal in ("portal.example.net", "private-token", "BrowserA", "F0", "C0"):
            self.assertNotIn(literal, view)
        for text in ("path with query", "application/zip", "200000", "file#", "conn#"):
            self.assertIn(text, view)
        r = copy.deepcopy(data["bfile"])
        r["conn_uids"] = ["wrong"]
        self.assertFalse(transaction_review(normalize(r), r, "files")[1])

    def test_all_edges_must_be_unique_successful_and_ordered(self):
        for key, updates in (
            ("binary", {"host": "updates.example.com"}),
            ("binary", {"uri": "/security/update.cab"}),
            ("binary", {"status_code": 304}),
            ("binary", {"resp_mime_types": ["text/plain"]}),
            ("binary", {"user_agent": "Ordinary Browser"}),
            ("binary", {"resp_fuids": ["F1", "Fz"]}),
            ("zfile", {"missing_bytes": 100}),
            ("bfile", {"is_orig": True}),
            ("bfile", {"duration": 120}),
            ("zfile", {"seen_bytes": 999}),
            ("bfile", {"id.resp_p": 8080}),
            ("bfile", {"uid": "CXXX"}),
            ("contact", {"id.orig_h": "192.168.44.77"}),
            ("contact", {"_source_path": "data/other/http.json"}),
            ("contact", {"host": "other.example.com"}),
            ("contact", {"ts": T + 460}),
            ("contact", {"user_agent": "Mozilla/5.0 BrowserA"}),
            ("zip", {"user_agent": "Microsoft BITS/7.0"}),
        ):
            with self.subTest(key=key, updates=updates):
                r = delivery()
                r[key].update(updates)
                _, rows = check(r)
                self.assertFalse(
                    any(
                        "verified-bits" in reason
                        for x in rows.values()
                        for _, _, reason in x.corroborated_signals
                    )
                )
        for key in ("zip", "binary", "contact", "bfile"):
            r = delivery()
            r["duplicate"] = r[key].copy()
            self.assertFalse(check(r)[0]["physical_id_set"])
        r = delivery()
        r["wrong-mime-duplicate"] = {**r["bfile"], "mime_type": "text/plain"}
        self.assertFalse(check(r)[0]["physical_id_set"])

    def test_public_address_query_and_network_context(self):
        for key, updates in (
            ("query", {"uri": "/json/203.0.113.4"}),
            ("query", {"ts": T + 60}),
            ("query", {"host": "example.net"}),
            ("query", {"response_body_len": 0}),
            ("upload", {"history": "S"}),
            ("upload", {"resp_bytes": 200}),
            ("upload", {"service": "ssl"}),
            ("upload", {"duration": 1}),
            ("upload", {"resp_pkts": 1}),
            ("upload", {"id.resp_h": "10.8.7.9"}),
        ):
            with self.subTest(key=key, updates=updates):
                r = lookup()
                r[key].update(updates)
                self.assertFalse(check(r)[0]["physical_id_set"])
        r = lookup()
        ans, rows = check(r)
        self.assertEqual(set(ans["physical_id_set"]), set(r))
        self.assertEqual(ans["ta_physical_ids"], {"TA0007": ["query"]})
        self.assertIn("own public IP lookup", rows["query"].review_activity[0])
        r["tls"] = {
            **r["upload"],
            "_source_path": "data/lab/ssl.json",
            "established": True,
            "server_name": "backup.example.org",
        }
        self.assertFalse(check(r)[0]["physical_id_set"])
        r = lookup()
        r["other"] = r["upload"].copy()
        self.assertFalse(check(r)[0]["physical_id_set"])
        r = lookup()
        r["other"] = r["query"].copy()
        self.assertFalse(check(r)[0]["physical_id_set"])

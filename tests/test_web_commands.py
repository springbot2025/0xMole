"""Inert access-log fixtures. Encoded data is parsed as text and never executed."""

import base64
import json
from urllib.parse import urlencode
import unittest

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.web_command_context import refine_web_commands, web_command_fact


PATH = "/files/uploads/diagnostic.php"


def access(ident, second, vector=None, *, resource=PATH, query=None, method="GET", status=200,
           size=150, agent="client-A", peer="192.0.2.4", vhost="app.example", collector="web/access.log"):
    if query is None and vector is not None:
        query = urlencode({"request": base64.b64encode(json.dumps(vector).encode()).decode()})
    uri = resource + ("?" + query if query else "")
    raw = f'{vhost} {peer} - - [15/Feb/2025:12:00:{second:02} +0000] "{method} {uri} HTTP/1.1" {status} {size} "-" "{agent}"'
    event = normalize({"raw_text": raw.strip(), "_source_path": "data/" + collector})
    row = Observation(ident, event.timestamp, event.source, event.host, "", ("", ""), (), (), [])
    return row, web_command_fact(event)


def selected(*entries):
    refine_web_commands([(row, fact) for row, fact in entries if fact is not None])
    return {row.ident for row, _ in entries if row.corroborated_signals}


class WebCommandTests(unittest.TestCase):
    def test_labeled_queries_only_and_no_post_inference(self):
        self.assertEqual(selected(
            access("upload", 1, method="POST", resource="/admin/upload.php"),
            access("static", 2, query="icon=clock"),
            access("one", 3, ["id"]),
            access("two", 4, query=urlencode({"request": json.dumps(["uname", "-r"])})),
            access("index", 5, query="page=2"),
        ), {"one", "two"})

    def test_regular_plugins_media_statuses_and_empty_responses(self):
        for change in ({"status": 404}, {"status": 302}, {"size": 0}, {"resource": "/plugins/diagnostics.php"},
                       {"resource": "/uploads/chart.png"}, {"resource": "/uploads/../diagnostics.php"}):
            with self.subTest(change=change):
                self.assertEqual(selected(access("one", 3, ["id"], **change),
                                          access("two", 4, ["uname", "-r"], **change)), set())
        self.assertEqual(selected(access("one", 1, ["id"]), access("two", 2, ["name", "address"]),
                                  access("admin", 3, method="POST", resource="/admin/plugin-install.php")), set())

    def test_shared_proxy_keeps_vhosts_resources_and_agents_separate(self):
        for change in ({"vhost": "other.example"}, {"agent": "client-B"}, {"peer": "192.0.2.5"},
                       {"resource": "/files/uploads/other.php"}, {"resource": PATH.upper()},
                       {"collector": "another/access.log"}, {"vhost": ""}):
            with self.subTest(change=change):
                self.assertEqual(selected(access("one", 1, ["id"]),
                                          access("two", 2, ["uname", "-r"], **change)), set())

    def test_invalid_opaque_duplicates_and_single_family_abstain(self):
        for bad in ("request=%%%%", "request=" + "X" * 1600, "request=%5B%7B%7D%5D",
                    "request=WyJpZCJd&request=WyJwcyIsIi1BIl0%3D"):
            self.assertEqual(selected(access("one", 1, ["uname", "-r"]), access("two", 2, query=bad)), set())
        self.assertEqual(selected(access("one", 1, ["uname", "-r"]),
                                  access("two", 2, ["lsb_release", "-a"])), set())

    def test_case_preserved_for_zeek_and_alternate_access_log_layout(self):
        uri = PATH + "?" + urlencode({"request": base64.b64encode(b'["ps","-A"]').decode()})
        event = normalize({"_source_path": "data/network/http.json", "ts": 1740000000, "method": "GET",
                           "uri": uri, "host": "fixture.example", "status_code": 200, "response_body_len": 20,
                           "user_agent": "test", "id.orig_h": "192.0.2.10"})
        self.assertIsNotNone(web_command_fact(event))
        self.assertIsNotNone(access("alt", 3, ["ps", "-A"], vhost="",
                                    collector="apache2/fixture.example-access.log.2")[1])

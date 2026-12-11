import unittest
from datetime import datetime, timezone

from oxmole.auth_events import auth_attempt
from oxmole.detection import detect
from oxmole.event import normalize


def event(line, file="syslog.log", **extra):
    return normalize({"_source_path": "data/collector/" + file, "raw_text": line, **extra})


SSH = "Accepted password for Mixed.Case from 2001:db8::10 port 12000 ssh2"


class NativeWebAuthTests(unittest.TestCase):
    def test_forwarder_preserves_both_clocks_and_native_issuer(self):
        for header in ["Apr 15 19:21:32", "2025-04-14T15:21:32Z Apr 15 19:21:32"]:
            e = event(f"{header} alpha.example sshd[31]: {SSH}", "auth.log.1")
            self.assertEqual((e.user, e.src_ip, e.fields["syslog_pid"]),
                             ("Mixed.Case", "2001:db8::10", "31"))
            self.assertEqual(e.fields["syslog_hostname"], "alpha.example")
            self.assertEqual(e.fields["syslog_localtime"], "04-15 19:21:32")
            self.assertEqual("collector_timestamp" in e.fields, header.startswith("2025"))
            self.assertIsNone(e.timestamp)
            self.assertIsNone(auth_attempt(e))

    def test_source_clock_and_ssh_method_boundaries(self):
        for header in ["2025-04-14T15:21:32+00:00 alpha.example sshd[31]: ",
                       "<86>1 2025-04-14T15:21:32Z alpha.example sshd 31 - - "]:
            e = event(header + SSH)
            self.assertEqual(e.timestamp, datetime(2025,4,14,15,21,32,tzinfo=timezone.utc).timestamp())
            self.assertEqual(auth_attempt(e).account, "Mixed.Case")
            other = event(header.replace("alpha.example", "alpha.other") + SSH)
            self.assertNotEqual(auth_attempt(e).host, auth_attempt(other).host)
            pk = event(header + SSH.replace("password", "publickey") + ": ED25519 SHA256:test")
            self.assertEqual(pk.fields["ssh_method"], "publickey")
            self.assertIsNone(auth_attempt(pk))

    def test_reject_embedded_spoofed_and_invalid_data(self):
        prefix = "2025-01-01T12:00:00Z node "
        for tail in ("sudo[19]: echo sshd[31]: " + SSH, "userapp: sshd[31]: " + SSH,
                     "sshd[31]: " + SSH.replace("12000", "99999"),
                     "sshd[31]: " + SSH.replace("Mixed.Case", "invalid user Test"),
                     "sshd[31]: " + SSH.replace("2001:db8::10", "dead:beef:"),
                     "Feb 31 00:00:00 node sshd[31]: " + SSH):
            e = event(prefix + tail, ssh_clock="absolute", ssh_method="password")
            self.assertNotIn("ssh_account", e.fields)
            self.assertIsNone(auth_attempt(e))

    def test_access_without_request_exposes_only_connection_facts(self):
        head = '192.0.2.4 - - [15/Apr/2025:12:00:01 +0200] '
        for line in (head + '"-" 408 0 "-" "-"', "vhost:443 " + head + '"-" 408 -'):
            e = event(line, "web_access.log")
            self.assertEqual((e.src_ip, e.fields["status_code"], e.fields["request_line"]),
                             ("192.0.2.4", "408", "absent"))
            self.assertEqual(e.timestamp, datetime(2025,4,15,10,0,1,tzinfo=timezone.utc).timestamp())
            self.assertNotIn("method", e.fields)
            self.assertNotIn("uri_raw", e.fields)
            self.assertEqual(detect([("no-request", {"_source_path":"data/node/web_access.log",
                                                   "raw_text":line})])["physical_id_set"], [])
        normal = event(head + '"GET /Foo HTTP/1.1" 200 17 "-" "client"', "web_access.log")
        self.assertEqual(normal.fields["uri_raw"], "/Foo")
        for bad in (head + '"bad" 408 0', head + '"-" 408 0 junk'):
            self.assertNotIn("request_line", event(bad, "web_access.log").fields)

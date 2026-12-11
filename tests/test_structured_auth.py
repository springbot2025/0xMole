import unittest
from datetime import datetime, timedelta, timezone

from oxmole.auth_events import auth_attempt
from oxmole.detection import collect, detect
from oxmole.event import normalize


BASE = datetime(2025, 4, 5, 2, tzinfo=timezone.utc)


def attempt(i, name=None, node="auth.example", client="192.0.2.30", delta=0):
    when = BASE + timedelta(seconds=i + delta)
    name = name or f"user{i // 16}"
    return {"_source_path": "data/relay/syslog.json", "app_name": "sshd", "programname": "sshd",
            "hostname": node, "procid": 33, "timereported": when.isoformat(),
            "timegenerated": (when + timedelta(minutes=30)).isoformat(),
            "message": f" Failed password for invalid user {name} from {client} port {20000 + i} ssh2"}


def flow(i):
    start = int((BASE + timedelta(minutes=30, seconds=i)).timestamp() * 1000)
    return {"_source_path": "data/gateway/flows.json", "protocolIdentifier": 6, "sourceTransportPort": 20000+i,
            "destinationTransportPort": 22, "sourceIPv4Address": "192.0.2.30", "destinationIPv4Address": "192.0.2.50",
            "flowStartMilliseconds": start-500, "flowEndMilliseconds": start+200}


class StructuredAuthTests(unittest.TestCase):
    def test_journal_uses_kernel_issuer_fields_and_preserves_source_clock(self):
        stamp = str(int(BASE.timestamp())*1000000)
        raw = {"_source_path":"data/node/journal.jsonl", "_COMM":"sshd", "_EXE":"/usr/sbin/sshd",
               "_HOSTNAME":"server", "_MACHINE_ID":"a"*32, "_TRANSPORT":"syslog", "_PID":"17",
               "MESSAGE":attempt(0)["message"].strip(), "SYSLOG_IDENTIFIER":"sshd",
               "__REALTIME_TIMESTAMP":str(int(stamp)+1500000), "_SOURCE_REALTIME_TIMESTAMP":stamp}
        observed = auth_attempt(normalize(raw))
        self.assertEqual(observed.received-observed.timestamp,1.5)
        self.assertNotEqual(observed.host,auth_attempt(normalize({**raw,"_MACHINE_ID":"b"*32})).host)
        for bad in ({"_COMM":"logger"}, {"_EXE":"/tmp/sshd"}, {"SYSLOG_IDENTIFIER":"unrelated"},
                    {"_TRANSPORT":"stdout"}, {"_PID":["17"]}, {"_MACHINE_ID":"bad"},
                    {"_SOURCE_REALTIME_TIMESTAMP":""}, {"MESSAGE":["untrusted array"]}):
            self.assertIsNone(auth_attempt(normalize({**raw,**bad})),bad)

    def test_source_identity_and_receive_time_are_independent(self):
        raw = attempt(0, "Mixed.Case")
        a = auth_attempt(normalize(raw))
        self.assertEqual((a.host, a.account, a.source_ip, a.invalid_account), ("data/relay|auth.example", "Mixed.Case", "192.0.2.30", True))
        self.assertEqual(a.received - a.timestamp, 1800)
        for bad in ({"programname": "userapp"}, {"app-name":"sudo"}, {"hostname":""},
                    {"timereported":"2025-04-05 02:00:00"}, {"timereported":"2025-02-31T04:00:00Z"},
                    {"procid":False}, {"message":"echo " + raw["message"]},
                    {"msg":"conflicting message"}, {"raw_text":"arbitrary"}, {"procid":"9999999999"}):
            self.assertIsNone(auth_attempt(normalize({**raw, **bad})), bad)

    def test_independent_connections_and_accounts_are_required(self):
        for make in (lambda i: attempt(i, "only-user"),
                     lambda i: attempt(i, node=f"n{i//16}"),
                     lambda i: attempt(i, client=f"192.0.2.{1+i//16}"),
                     lambda i: attempt(i, delta=i*400),
                     lambda i: {**attempt(i), "message":attempt(i)["message"].replace(str(20000+i), "2222")},
                     lambda i: {**attempt(i), "message":attempt(i)["message"].replace("invalid user ", "")}):
            self.assertEqual(detect([(str(i), make(i)) for i in range(64)])["physical_id_set"], [])

    def test_each_account_cites_observed_first_and_last_distinct_ports(self):
        raw = [(f"a{i}",attempt(i)) for i in range(64)]
        wanted = {f"a{i}" for i in (0,15,16,31,32,47,48,63)}
        self.assertEqual(set(detect(raw)["physical_id_set"]),wanted)
        self.assertEqual(set(detect(reversed(raw))["physical_id_set"]),wanted)

    def test_scanner_and_failed_logins_share_exact_host_peer_and_time(self):
        def access(host, client, when, agent):
            return {**attempt(0,node=host), "app_name":"nginx","programname":"nginx",
                    "message":f'{client} - - [{when}] 192.0.2.50 "GET /missing HTTP/1.1" 404 - "-" "{agent}" 1 80'}
        good = ("auth.example", "192.0.2.30", "05/Apr/2025:02:00:00 +0000", "Nmap Scripting Engine")
        web = [("good", access(*good)), ("otherhost",access("auth.invalid",*good[1:])),
               ("otherpeer",access(good[0],"192.0.2.40",*good[2:])), ("old",access(*good[:2],"05/Apr/2024:02:00:00 +0000",good[3])),
               ("browser",access(*good[:3],"Browser"))]
        res = detect([(str(i),attempt(i)) for i in range(64)] + web)
        self.assertEqual(set(res["physical_id_set"]) & {k for k,_ in web},{"good"})

    def test_exact_ipfix_interval_and_repeated_destination_support(self):
        records = [(f"a{i}",attempt(i)) for i in range(64)]
        middle = [i for i in range(64) if i%16 in (2,3,4,5)]
        flows = [(f"f{i}",flow(i)) for i in middle]
        def found(rows):
            return {r.ident for r in collect(rows) if "separate TCP flow" in (r.review_note or "")}
        expected = {f"a{i}" for i in middle if i%16 in (2,5)}
        self.assertEqual(found(records+flows),expected)
        self.assertEqual(found(list(reversed(flows+records))),expected)
        self.assertFalse(found(records + flows[:4]))
        self.assertFalse(found(records + [(k,{**r,"flowEndMilliseconds":1}) for k,r in flows]))
        self.assertFalse(found(records + [(k,{**r,"protocolIdentifier":17}) for k,r in flows]))
        self.assertFalse(found(records + [(k,{**r,"sourceIPv4Address":"192.0.2.55"}) for k,r in flows]))
        self.assertFalse(found(records + flows + [(k+"x",r) for k,r in flows]))

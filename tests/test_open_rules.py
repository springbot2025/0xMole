"""Offline Zircolite coverage, source typing, failure handling, and physical-ID retention."""
import hashlib
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET

from oxmole.detection import collect, predict
from oxmole.event import normalize
from oxmole.open_rules import (ASSETS, SCHEMA, OpenRulesCollector, catalog, create_database, scan_batch)


def sysmon(image, *, cmd="", code=1, data=None, provider="Linux-Sysmon"):
    root = ET.Element("Event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name=provider)
    ET.SubElement(system, "Channel").text = provider + "/Operational"
    ET.SubElement(system, "Computer").text = "终端-甲.corp"
    ET.SubElement(system, "EventID").text = str(code)
    ET.SubElement(system, "TimeCreated", SystemTime="2025-05-04T05:06:07.100Z")
    fields = ET.SubElement(root, "EventData")
    for key, value in {"Image": image, "CommandLine": cmd, **(data or {})}.items():
        ET.SubElement(fields, "Data", Name=key).text = value
    return {"_source_path": "data/终端-甲/records.xml", "raw_text": ET.tostring(root, encoding="unicode")}


def endpoint(outcome, *, action="CREATE", path="/dev/shm/observer", extra=None):
    return {"hostname": "终端-甲.corp", "timestamp_ms": 1746335167100, "object": "PROCESS",
            "action": action, "_source_path": "data/终端-甲/ecar.json",
            "properties": {"image_path": path, "command_line": path, "outcome": outcome, **(extra or {})}}


def audit(kind, body, host="终端-甲", serial=123):
    return {"_source_path": f"data/{host}/audit.log",
            "raw_text": f"type={kind} msg=audit(1746335167.100:{serial}): {body}"}


def candidates(records):
    engine = OpenRulesCollector()
    for ident, record in records:
        engine.feed(ident, normalize(record), record)
    rows = []
    engine.apply(rows)
    return rows


class OpenRulesTests(unittest.TestCase):
    def test_release_coverage_and_every_enabled_query_executes(self):
        manifest, categories, excluded = catalog()
        self.assertEqual({k: len(v) for k, v in categories.items()},
                         {"auditd": 63, "process_creation": 192, "file_event": 32,
                          "network_connection": 10, "sudo": 1, "syslog": 2, "kernel": 1, "linux": 3})
        self.assertEqual(len(excluded), 8)
        for filename, digest in manifest["artifacts"].items():
            self.assertEqual(digest, hashlib.sha256((ASSETS / filename).read_bytes()).hexdigest())
        for category, rules in categories.items():
            with self.subTest(category=category):
                db = create_database(SCHEMA[category])
                list(scan_batch(db, rules, [dict.fromkeys(SCHEMA[category], "known")]))
                db.close()

    def test_bound_values_never_become_sql_and_offsets_are_input_positions(self):
        rule = {"rule": ["SELECT * FROM logs WHERE Image='/bin/agent'"], "required_fields": ["Image"]}
        db = create_database(["Image"])
        result = list(scan_batch(db, [rule], [{"iMaGe": "' OR 1=1 --"}, {}, {"IMAGE": "/bin/agent"}]))
        self.assertEqual(result, [(2, rule)])
        self.assertEqual(list(scan_batch(db, [rule], [{"IMAGE": "/BIN/AGENT"}])), [(0, rule)])
        db.close()

    def test_regex_timeout_abstains_per_record_even_in_negated_filter(self):
        from oxmole.open_rules import _regex
        class Budgeted:
            def search(self, text, timeout):
                if text == "slow value":
                    raise TimeoutError
                return _regex("skip").search(text, timeout=timeout)
        negative = {"rule": ["SELECT * FROM logs WHERE NOT COALESCE((Image REGEXP 'skip'), 0)"]}
        independent = {"rule": ["SELECT * FROM logs WHERE Image='slow value'"]}
        db = create_database(["Image"])
        with patch("oxmole.open_rules._regex", return_value=Budgeted()):
            result = list(scan_batch(db, [negative, independent], [{"Image":"slow value"}, {"Image":"other"}]))
        self.assertEqual(result, [(1, negative), (0, independent)])
        db.close()

    def test_regex_budget_with_real_engine_and_long_input(self):
        rule = {"rule": ["SELECT * FROM logs WHERE Image REGEXP '(a+)+$'"]}
        fallback = {"rule": ["SELECT * FROM logs WHERE Status='ok'"]}
        oversized = "a" * 4096 + "!"
        records = [{"Image": oversized, "Status": "ok"}, {"Image": "aaa"}]
        db = create_database(["Image", "Status"])
        try:
            self.assertEqual(list(scan_batch(db, [rule], records)), [(1, rule)])
            self.assertIn(oversized, db.timed_out_values)
            self.assertEqual(list(scan_batch(db, [fallback], records)), [(0, fallback)])
        finally:
            db.close()

    def test_linux_sysmon_ecar_and_failed_or_wrong_source(self):
        records = [
            ("xml:17", sysmon("/dev/shm/observer")),
            ("json:8", endpoint("success")),
            ("json:9", endpoint("failure")),
            ("json:10", endpoint("success", extra={"audit_exit": "-13"})),
            ("json:11", endpoint("success", action="execute_attempt")),
            ("win:3", sysmon("/dev/shm/observer", provider="Microsoft-Windows-Sysmon")),
            ("normal:42", sysmon("/usr/bin/true", cmd="true")),
            ("mistyped:51", sysmon("/dev/shm/observer", code=5)),
            ("lookalike:53", sysmon("/usr/bin/printf", cmd="printf /dev/shm/observer")),
        ]
        hits = candidates(records)
        self.assertEqual({r.ident for r in hits}, {"xml:17", "json:8"})
        for row in hits:
            self.assertTrue(row.review_only)
            self.assertEqual(row.host_identity, "终端-甲.corp")
            self.assertTrue(any("5cd16c8f-44a6-4654-81e7-a84d6db507d4" in s[2] for s in row.review_signals))
            self.assertEqual(row.corroborated_signals, [])
        self.assertEqual(predict(hits)["physical_id_set"], [])
        self.assertEqual(candidates([]), [])

    def test_audit_success_is_scoped_and_physical_ids_are_not_transferable(self):
        target = 'item=0 name="/etc/ld.so.preload" nametype=CREATE'
        call = 'arch=c000003e syscall=257 success=yes exit=3 exe="/usr/bin/touch"'
        cases = [
            ("path:27", audit("PATH", target)), ("call:28", audit("SYSCALL", call)),
            ("isolated:99", audit("PATH", target, serial=99)),
            ("denied:32", audit("PATH", target, serial=32)),
            ("denied:33", audit("SYSCALL", call.replace("yes exit=3", "no exit=-13"), serial=32)),
            ("other:34", audit("SYSCALL", call, host="other", serial=99)),
            ("conflict:55", audit("PATH", target, serial=55)),
            ("conflict:56", audit("SYSCALL", call, serial=55)),
            ("conflict:57", audit("SYSCALL", call, serial=55)),
        ]
        self.assertEqual([r.ident for r in candidates(cases)], ["path:27"])

    def test_service_stop_and_sudo_use_real_typed_messages(self):
        base = "pid=1 uid=0 msg='unit=firewalld comm=\"systemd\" res=success'"
        prefix = "2025-05-04T05:06:07Z 终端-甲 sudo[88]: "
        grant = "alice : TTY=pts/1 ; PWD=/home/alice ; USER=#-1 ; COMMAND=/usr/bin/id"
        records = [
            ("unit:13", audit("SERVICE_STOP", base)), ("failed:14", audit("SERVICE_STOP", base.replace("success","failed"))),
            ("sudo:7", {"_source_path":"data/host/auth.log","raw_text":prefix+grant}),
            ("failed:8", {"_source_path":"data/host/auth.log","raw_text":prefix+"user NOT in sudoers ; "+grant}),
            ("fake:9", {"_source_path":"data/host/auth.log","raw_text":prefix.replace("sudo[88]", "application")+grant}),
        ]
        self.assertEqual({r.ident for r in candidates(records)}, {"unit:13", "sudo:7"})

    def test_integrated_review_keeps_original_rule_attribution_and_static_contract(self):
        records = [("phys-024", sysmon("/dev/shm/observer"))]
        rows = collect(records, review_context=True)
        found = [r for r in rows if any(s[2].startswith("Zircolite/") for s in r.review_signals)]
        self.assertEqual([r.ident for r in found], ["phys-024"])
        self.assertEqual(found[0].review_role, "open-rule-match")
        self.assertIn("DRL-1.1", found[0].review_note)
        self.assertEqual(predict(rows)["physical_id_set"], [])
        self.assertFalse(any(r.review_signals for r in collect(records)))


if __name__ == "__main__":
    unittest.main()

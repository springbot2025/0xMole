"""Regression checks for passive audit reload evidence and transaction scoping."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from oxmole.audit_context import audit_fact
from oxmole.detection import collect, detect
from oxmole.event import normalize


NOW = 1_722_999_000
HOST = "lab-linux-31"
RULE = "/etc/audit/rules.d/tenant-visibility.rules"
EXE = "/dev/shm/ephemeral-worker"
BOOT = "12345678-90ab-cdef-1234-567890abcdef"
OTHER_BOOT = "12345678-90ab-cdef-1234-567890abcdea"


def endpoint(ident, second, object_type, action, *, host=HOST, executable=EXE, pid=6611,
             path=RULE, boot=BOOT):
    data = {"image_path": executable}
    if object_type == "FILE":
        data["file_path"] = path
    return ident, {"_source_path": f"data/{host}/ecar.json", "hostname": host,
                   "timestamp_ms": (NOW + second) * 1000, "object": object_type,
                   "action": action, "pid": pid, "principal": "svc-sample",
                   "boot_id": boot, "properties": data}


def reload(ident="effect", seconds=15, *, host=HOST, app="auditd", path=RULE, basename=True):
    stamp = datetime.fromtimestamp(NOW + seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    target = path.rsplit("/", 1)[-1] if basename else path
    return ident, {"_source_path": f"data/{host}/syslog.log", "raw_text":
                   f"<86>1 {stamp} {host} {app} 902 - - Reload rejected: {target} missing from input."}


def native(ident, kind, body="", *, host=HOST, seconds=11, boot=BOOT, serial=73,
           source="audit.log", success=True, executable=EXE, fractional="125"):
    if kind == "SYSCALL":
        outcome = "success=yes exit=0" if success else "success=no exit=-13"
        body = f'arch=c000003e syscall=263 {outcome} pid=6611 exe="{executable}"'
    elif kind == "PATH":
        body = f'item=1 name="{RULE}" nametype=DELETE'
    return ident, {"_source_path": f"data/{host}/{source}", "raw_text":
                   f"type={kind} msg=audit({NOW + seconds}.{fractional}:{serial}): {body} boot_id={boot}"}


def same_chain():
    return [
        endpoint("process", 10, "PROCESS", "CREATE"),
        endpoint("file-change", 12, "FILE", "DELETE"),
        reload(),
    ]


def promoted(rows):
    return {row.ident for row in collect(rows)
            if any(reason.startswith(("audit-reload-", "audit-serial-"))
                   for _, _, reason in row.corroborated_signals)}


class AuditContextTests(unittest.TestCase):
    def test_reload_effect_corroborates_prior_matching_volatile_delete(self):
        records = [endpoint("file-change", 12, "FILE", "DELETE"), reload()]
        self.assertEqual(promoted(records), {"effect"})
        result = detect(records)
        self.assertIn("effect", result["physical_id_set"])
        self.assertIn("effect", result["ta_physical_ids"]["TA0112"])

    def test_native_transaction_has_exact_live_actor_and_independent_effect(self):
        records = same_chain() + [native("audit-call", "SYSCALL", fractional="1250"),
                                  native("audit-path", "PATH", fractional="125")]
        self.assertEqual(promoted(records), {"effect", "audit-call", "audit-path"})
        result = detect(records)
        self.assertTrue({"file-change", "effect", "audit-call", "audit-path"} <= set(result["physical_id_set"]))

    def test_native_transaction_without_duplicate_endpoint_file_record(self):
        records = [
            endpoint("process", 10, "PROCESS", "CREATE"),
            native("audit-call", "SYSCALL"), native("audit-path", "PATH"),
            reload(),
        ]
        self.assertEqual(promoted(records), {"effect", "audit-call", "audit-path"})
        self.assertFalse(promoted(records[:-1]))
        self.assertFalse(promoted(records[1:]))

    def test_serial_cannot_bridge_boot_time_source_host_or_failure(self):
        good_call = native("audit-call", "SYSCALL")
        for case in (
            [good_call, native("audit-path", "PATH", boot=OTHER_BOOT)],
            [good_call, native("audit-path", "PATH", seconds=12)],
            [good_call, native("audit-path", "PATH", host="lab-linux-32")],
            [good_call, native("audit-path", "PATH", source="audit.log.1")],
            [native("audit-call", "SYSCALL", success=False), native("audit-path", "PATH")],
            [native("audit-call", "SYSCALL", executable="/usr/bin/other"), native("audit-path", "PATH")],
            [native("audit-call", "SYSCALL", boot=OTHER_BOOT), native("audit-path", "PATH", boot=OTHER_BOOT)],
        ):
            with self.subTest(case=case):
                self.assertEqual(promoted(same_chain() + case), {"effect"})

    def test_native_witnesses_do_not_survive_recycled_pid_between_sources(self):
        records = same_chain() + [
            native("audit-call", "SYSCALL"),
            native("audit-path", "PATH"),
            endpoint("observed-exit", 11.5, "PROCESS", "TERMINATE"),
            endpoint("new-occupant", 11.6, "PROCESS", "CREATE"),
        ]
        self.assertEqual(promoted(records), {"effect"})

    def test_maintenance_and_unrelated_reload_are_not_strong_evidence(self):
        records = [
            endpoint("maintenance", 12, "FILE", "DELETE", executable="/usr/bin/apt"),
            reload(),
        ]
        self.assertFalse(promoted(records))
        self.assertEqual(detect(records)["physical_id_set"], [])
        compared = [row for row in collect(records, review_context=True) if row.ident == "effect"]
        self.assertEqual(len(compared), 1)
        self.assertTrue(compared[0].review_signals)
        self.assertIsNone(audit_fact(normalize(reload(app="logger")[1])))

    def test_effect_requires_time_host_and_unambiguous_file(self):
        original = endpoint("file-change", 12, "FILE", "DELETE")
        for case in (
            [original, reload(seconds=45)],
            [original, reload(seconds=10)],
            [original, reload(host="lab-linux-32")],
            [original, reload(path="/etc/audit/rules.d/unrelated.rules")],
            [original, reload(), endpoint("second-change", 13, "FILE", "DELETE",
                                         pid=6812, executable="/usr/bin/other")],
        ):
            with self.subTest(case=case):
                self.assertFalse(promoted(case))


if __name__ == "__main__":
    unittest.main()

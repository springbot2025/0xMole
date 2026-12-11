from dataclasses import replace
import unittest

from oxmole.detection import collect, predict
from oxmole.event import normalize
from oxmole.linux_audit_fragments import AuditFragmentCollector, ROLE, fragment_supports_tactic
from test_native_linux_audit import execve, line, proctitle


def event(kind, body, sec, serial, **kwargs):
    return line(kind, body, stamp=f"{1700000000+sec}.156", serial=serial, **kwargs)


def service(name, start, sec, serial, **kwargs):
    return event("SERVICE_START" if start else "SERVICE_STOP", 'pid=1 uid=0 auid=4294967295 ses=4294967295 '
                 f'msg=\'unit={name} comm="systemd" exe="/lib/systemd/systemd" hostname=? addr=? terminal=? res=success\'',
                 sec, serial, **kwargs)


def cmd(argv, sec, serial, **kwargs):
    return execve(argv, stamp=f"{1700000000+sec}.156", serial=serial, **kwargs)


def fragments(entries):
    collector = AuditFragmentCollector()
    for name, row in entries.items():
        collector.feed(name, normalize(row), row)
    rows = []
    collector.apply(rows)
    return {r.ident: r for r in rows}


class FragmentAuditTest(unittest.TestCase):
    def test_unknown_program_can_expose_named_object_in_sparse_export(self):
        row = cmd(["site-specific-tool", "/etc/pam.d/example"], 1, 11)
        items = {"fragment": row}
        found = fragments(items)["fragment"]
        self.assertEqual(found.review_activity, ("site-specific-tool", "/etc/pam.d/example"))
        self.assertEqual(found.witnesses, ())
        for i in range(9):
            items[str(i)] = cmd(["other-program", "ordinary_argument"], i+5, i+42)
        self.assertFalse(fragments(items))

    def test_sparse_request_visible_but_cannot_gain_tactic_from_itself(self):
        request = cmd(["touch","./.new-artifact"], 1, 3)
        r = fragments({"request": request})["request"]
        self.assertEqual(r.review_activity, ("touch", "./.new-artifact"))
        self.assertEqual(r.review_role, ROLE)
        self.assertTrue(r.review_only)
        self.assertEqual(r.witnesses, ())
        self.assertFalse(fragment_supports_tactic(r, r, "TA0005"))
        rows = collect([("request",request)], True)
        self.assertEqual(rows[0].review_role, ROLE)
        self.assertEqual(predict([r for r in rows if not r.review_only]), predict(collect([("request",request)])))

    def test_argv_proctitle_and_wrapped_repeat_are_not_independent_witnesses(self):
        argv = ["cat", "/etc/shadow"]
        entries = {"direct": cmd(argv, 2, 3), "sudo": cmd(["sudo", *argv], 1, 2),
                   "title": proctitle(argv, stamp="1700000002.156", serial=3)}
        rows = fragments(dict(reversed(list(entries.items()))))
        self.assertEqual(rows["direct"].review_role, ROLE)
        self.assertEqual(rows["sudo"].review_activity[0], "sudo cat")
        self.assertTrue(all(not r.witnesses and not r.corroborated_signals for r in rows.values()))
        self.assertEqual(rows["title"].audit_event, rows["direct"].audit_event)
        self.assertNotEqual(rows["sudo"].audit_event, rows["direct"].audit_event)
        self.assertFalse(fragments({"bad": cmd(["cat","--help","/etc/shadow"], 1, 3)}))
        self.assertFalse(fragments({"first": entries["direct"], "duplicate": entries["direct"]}))

    def test_service_control_uses_exact_recorded_operation_and_scope(self):
        req = cmd(["systemctl", "stop", "auditd.service"], 3, 3)
        outcome = service("auditd", False, 4, 4)
        rows = fragments({"stop": outcome, "request": req})
        self.assertEqual(rows["request"].witnesses, ("stop",))
        self.assertTrue(fragment_supports_tactic(rows["request"], rows["stop"], "TA0112"))
        self.assertFalse(fragment_supports_tactic(rows["request"], rows["stop"], "TA0010"))
        for changed in (service("auditd", False, 9, 9), service("auditd", True, 4, 4),
                        service("auditd", False, 4, 4, node="other"), service("audit", False, 4, 4),
                        service("auditd", False, 2, 2), service("auditd", False, 3, 3),
                        {**outcome, "boot_id":"b"*32}):
            altered = fragments({"request": req, "stop": changed})
            self.assertFalse(altered["request"].witnesses)
        mixed = fragments({"request":req, "other":cmd(["systemctl","stop","auditd"],2,2), "stop":outcome})
        self.assertFalse(any(r.witnesses for r in mixed.values()))
        self.assertFalse(fragment_supports_tactic(rows["request"], replace(rows["stop"],ident="other"), "TA0112"))
        self.assertFalse(fragment_supports_tactic(rows["request"], replace(rows["stop"],audit_event=rows["request"].audit_event), "TA0112"))
        ordinary = fragments({"req":cmd(["systemctl","stop","example"],3,3), "effect":service("example",False,4,4)})
        self.assertFalse(fragment_supports_tactic(ordinary["req"], ordinary["effect"], "TA0112"))

    def test_new_short_lifecycle_requires_local_baseline_and_never_verifies_a_tactic(self):
        entries = {}
        for i, unit in enumerate(("maintenance-a","maintenance-b","maintenance-c")):
            for j in range(4):
                entries[f"{i}-{j}"] = service(unit, j % 2 == 0, 1000*j+i, 20*j+i)
        pair = {"start": service("once",True,90000,201), "stop": service("once",False,90000,202)}
        self.assertFalse(fragments(pair))
        rows = fragments(entries | pair)
        self.assertEqual(set(rows), {"start","stop"})
        self.assertFalse(rows["start"].witnesses)
        self.assertFalse(fragment_supports_tactic(rows["start"],rows["stop"],"TA0010"))
        self.assertFalse(fragments(entries | pair | {"older":service("once",True,0,3)}))
        self.assertFalse(fragments(entries | {"start":pair["start"], "stop":service("once",False,90010,202)}))

    def test_payload_supplied_actor_and_service_scope_are_validated(self):
        good = service("auditd",False,5,5)
        for change in [('exe="/lib/systemd/systemd"','exe="/home/fake"'),
                       ('res=success','res=failed'), ('pid=1','pid=999'),
                       ('unit=auditd','unit=auditd unit=other')]:
            self.assertFalse(fragments({"record":{**good, "raw_text":good["raw_text"].replace(*change)}}))
        self.assertFalse(fragments({"spoof":{**good, "_source_path":"data/host/mail.log"}}))

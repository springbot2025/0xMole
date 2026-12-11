import unittest

from test_linux_audit_fragments import cmd, fragments, service
from oxmole.detection import collect, predict
from oxmole.linux_audit_fragments import MAX_CONTROL_STATES


class SensorStops(unittest.TestCase):
    def test_distinct_successes_get_one_bounded_review_without_tactic_links(self):
        data = {f"r{i:02d}":service("auditbeat",False,i*280, i+10) for i in range(15)}
        data["zz-copy"] = data["r02"]
        rows = fragments(dict(reversed(list(data.items()))))
        self.assertEqual(len(rows), 8)
        self.assertEqual(len({r.review_group for r in rows.values()}), 1)
        self.assertIn("r00", rows)
        self.assertIn("r14", rows)
        self.assertEqual(sum(bool(r.review_signals) for r in rows.values()), 1)
        self.assertIn("15 distinct successful",rows["r00"].review_note)
        self.assertTrue(all(not r.witnesses for r in rows.values()))
        self.assertEqual(predict(collect(list(data.items()))), {"physical_id_set":[],"ta_physical_ids":{}})

    def test_failed_conflicting_or_wrong_source_cannot_be_used_as_a_stop(self):
        stop = service("falco",False,0,10)
        failed = {**stop, "raw_text":stop["raw_text"].replace("res=success","res=failed")}
        for events in ({"f":failed}, {"s":stop,"f":failed}, {"f":failed,"s":stop},
                       {"x":{**stop,"raw_text":stop["raw_text"].replace("pid=1 ","pid=22 ")}},
                       {"x":{**stop,"_source_path":"data/alpha.example/mail.log"}}):
            self.assertFalse(fragments(events))

    def test_late_or_out_of_order_restart_is_matched_only_in_its_scope(self):
        stop = service("wazuh-agent",False,1,12)
        start = service("wazuh-agent",True,3,13)
        self.assertFalse(fragments({"stop":stop,"start":start}))
        self.assertFalse(fragments({"start":start,"stop":stop}))
        for different in (service("wazuh-agent",True,3,10), service("wazuh-agent",True,3600,14),
                          service("wazuh-agent",True,3,13,node="other"),
                          {**start,"boot_id":"b"*32}, service("suricata",True,3,13)):
            self.assertIn("stop",fragments({"start":different,"stop":stop}))

    def test_explicit_restart_and_confirmation_after_recovery_do_not_promote_stops(self):
        stop = service("auditd",False,3,13)
        root = cmd(["systemctl","restart","auditd"],1,10)
        self.assertNotIn("stop",fragments({"request":root,"stop":stop}))
        records = {"request":cmd(["systemctl","stop","auditd"],1,10),"stop":stop,
                   "recovered":service("auditd",True,4,14)}
        found = fragments(records)
        self.assertFalse(found["request"].witnesses)
        self.assertNotIn("stop",found)

    def test_busy_unrelated_units_do_not_displace_sensor_and_own_overflow_abstains(self):
        noisy = {str(i):service(f"timer-{i}",True,i,1000+i) for i in range(180)}
        noisy["monitored"] = service("suricata",False,200,1400)
        self.assertIn("monitored",fragments(noisy))
        overflow = {str(i):service("zeek",False,300*i,3000+i) for i in range(MAX_CONTROL_STATES+1)}
        self.assertFalse(fragments(overflow))

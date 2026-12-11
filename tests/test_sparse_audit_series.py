import unittest

from test_linux_ausearch import entry, rows
from oxmole.detection import collect, predict
from oxmole.linux_audit_fragments import fragment_supports_tactic


class SparseAuditSeries(unittest.TestCase):
    def test_many_titles_describe_observations_not_account_creations(self):
        events = [(str(i), entry("PROCTITLE", "proctitle=useradd tech", i)) for i in range(1, 55)]
        events.extend([("re-export", events[-1][1]), ("wrapper", entry("PROCTITLE", "proctitle=sudo useradd tech", 0))])
        observations = rows(events)
        root = next(r for r in observations.values() if r.review_signals)
        self.assertIn("55 observed audit events", root.review_note)
        self.assertIn("one process", root.review_note)
        self.assertLessEqual(len(observations), 4)
        self.assertFalse(root.witnesses)
        self.assertFalse(predict(collect(events))["physical_id_set"])

    def test_actions_keep_direction_size_and_account_options(self):
        events = [
            ("minus", entry("PROCTITLE", "proctitle=chattr -i /var/spool/cron/operator", 1)),
            ("plus", entry("PROCTITLE", "proctitle=chattr +i /var/spool/cron/operator", 2)),
            ("plain", entry("EXECVE", "argc=3 a0=chattr a1=-a a2=/tmp/file", 3)),
            ("small", entry("EXECVE", "argc=4 a0=split a1=-b a2=4096 a3=export.bin", 4)),
            ("large", entry("EXECVE", "argc=4 a0=split a1=-b a2=8192 a3=export.bin", 5)),
            ("daemon", entry("PROCTITLE", "proctitle=useradd -s /sbin/nologin maint", 6)),
            ("terminal", entry("PROCTITLE", "proctitle=useradd -s /bin/sh maint", 7)),
        ]
        found = rows(events)
        self.assertIn("Remove immutable requested on a privileged", found["minus"].review_note)
        self.assertIn("Set immutable", found["plus"].review_note)
        self.assertIn("a named path", found["plain"].review_note)
        self.assertIn("-b 4096", found["small"].review_note)
        self.assertIn("-b 8192", found["large"].review_note)
        self.assertIn("/sbin/nologin", found["daemon"].review_note)
        self.assertIn("/bin/sh", found["terminal"].review_note)
        self.assertTrue(all(not r.witnesses for r in found.values()))
        self.assertFalse(predict(collect(events))["physical_id_set"])

    def test_confirmed_ordinary_account_name_is_search_context(self):
        request = entry("EXECVE", "argc=2 a0=useradd a1=operator", 10)
        body = "pid=734 uid=root msg='op=adding user acct=operator id=1200 exe=/usr/sbin/useradd res=success'"
        outcome = entry("ADD_USER", body, 11)
        hits = rows([("request",request),("effect",outcome)])
        self.assertIn("ADD_USER reports success", hits["request"].review_note)
        self.assertEqual(hits["request"].review_group, hits["effect"].review_group)
        self.assertFalse(fragment_supports_tactic(hits["request"],hits["effect"],"TA0003"))
        self.assertFalse(predict(collect([("request",request),("effect",outcome)]))["physical_id_set"])
        for mismatch in (entry("ADD_USER", body, 9), entry("ADD_USER",body.replace("=operator","=someone"),11),
                         entry("ADD_USER", body, 11, day="04/08/25"), entry("ADD_USER", body, 11, time="03:02:21.137"),
                         entry("ADD_USER", body.replace("res=success","res=failed"),11)):
            with self.subTest(raw=mismatch):
                isolated = rows([("request",request),("other",mismatch)])["request"]
                self.assertNotIn("ADD_USER reports success", isolated.review_note)

    def test_identical_observations_of_routine_maintenance_do_not_support_an_attack_tactic(self):
        examples = [
            ("split", entry("EXECVE", "argc=4 a0=split a1=-b a2=1M a3=archive", 1)),
            ("wrapper", entry("PROCTITLE", "proctitle=sudo chattr -i /var/spool/cron/operator", 2)),
            ("change", entry("PROCTITLE", "proctitle=chattr -i /var/spool/cron/operator", 3)),
            ("new", entry("PROCTITLE", "proctitle=useradd named-user", 4)),
        ]
        observed = rows(examples)
        self.assertFalse(predict(collect(examples))["physical_id_set"])
        for root in observed.values():
            for peer in observed.values():
                for tactic in ("TA0010","TA0005","TA0003"):
                    self.assertFalse(fragment_supports_tactic(root, peer, tactic))

from dataclasses import replace
import unittest

from oxmole.event import normalize
from oxmole.linux_audit_fragments import (
    AuditFragmentCollector,
    fragment_supports_tactic,
)
from oxmole.linux_ausearch import (
    audit_wall_seconds,
    audit_wall_time,
    interpreted_argv,
    interpreted_header,
)


def entry(
    kind,
    body,
    serial,
    day="04/07/25",
    time="03:02:01.137",
    path="data/host/collected/interpret.txt",
    **extra,
):
    return {
        "_source_path": path,
        "raw_text": f"node=host type={kind} msg=audit({day} {time}:{serial}) : {body}",
        **extra,
    }


def rows(inputs):
    collector = AuditFragmentCollector()
    for ident, row in inputs:
        collector.feed(ident, normalize(row), row)
    result = []
    collector.apply(result)
    return {r.ident: r for r in result}


class InterpretedAuditTest(unittest.TestCase):
    def test_ambiguous_locale_and_zone_never_get_an_epoch_or_cross_file_comparison(
        self,
    ):
        rec = entry("EXECVE", "argc=3 a0=touch a1=-- a2=./.file", 10)
        row = rows([("id", rec)])["id"]
        self.assertIsNone(row.timestamp)
        self.assertEqual(audit_wall_seconds(row.audit_event), 10921.137)
        self.assertEqual(audit_wall_time(row.audit_event), "04/07/25 03:02:01.137")

        def valid(**options):
            event = entry("EXECVE", "argc=1 a0=tool", 1, **options)
            return interpreted_header(normalize(event), event)

        self.assertNotEqual(
            valid()[0][:4], valid(path="data/host/other/interpret.txt")[0][:4]
        )
        self.assertNotEqual(valid()[0][:4], valid(day="07/04/25")[0][:4])
        self.assertNotEqual(valid()[0][:4], valid(boot_id="a" * 32)[0][:4])
        for day in ("2023-02-29", "32/05/2025", "13/15/25", "02/31/2025"):
            self.assertIsNone(valid(day=day))
        for day in ("2024-02-29", "29.02.2024", "02/29/2024"):
            self.assertIsNotNone(valid(day=day))
        self.assertIsNone(valid(time="24:01:00.111"))
        self.assertIsNone(valid(path="data/host/../interpret.txt"))
        self.assertIsNone(audit_wall_time(()))

    def test_argv_field_boundaries_and_title_are_different(self):
        self.assertEqual(
            interpreted_argv("EXECVE", 'argc=3 a0=/site/tool a1="data file" a2=--info'),
            ("/site/tool", "data file", "--info"),
        )
        for body in (
            "argc=2 a0=split a3=foo",
            "argc=1 a0=split a1=arg",
            "argc=3 a0=split a1=x a1=y",
            'argc=2 a0=split a1="bad',
            "argc=0",
        ):
            self.assertFalse(interpreted_argv("EXECVE", body))
        for body in (
            "argc=2 a0=tool a1=obj",
            "proctitle=a; b",
            "proctitle=grep \u001b[31m",
        ):
            self.assertFalse(interpreted_argv("PROCTITLE", body))
        self.assertFalse(
            rows([("readme", entry("PROCTITLE", "proctitle=grep -E useradd|root", 1))])
        )

    def test_repeated_rendered_records_do_not_create_independent_evidence(self):
        rec = entry("PROCTITLE", "proctitle=sudo chattr -i /var/spool/cron/Evidence", 7)
        found = rows([("original", rec), ("repeat", rec)])
        self.assertEqual(set(found), {"original"})
        root = found["original"]
        self.assertEqual(
            root.review_activity, ("sudo chattr", "/var/spool/cron/Evidence")
        )
        self.assertIn("process title only", root.review_note)
        self.assertFalse(root.witnesses)
        altered = entry("PROCTITLE", "proctitle=useradd other", 7)
        self.assertFalse(rows([("original", rec), ("conflicting", altered)]))
        split = entry("EXECVE", "argc=4 a0=split a1=-b a2=1200 a3=Report.CSV", 8)
        s = rows([("s", split)])["s"]
        self.assertEqual(s.review_activity, ("split", "Report.CSV"))
        self.assertFalse(s.witnesses)
        self.assertFalse(fragment_supports_tactic(s, root, "TA0010"))

    def test_account_request_and_actual_user_record_remain_distinct(self):
        title = entry(
            "PROCTITLE",
            "proctitle=/sbin/useradd -d /home/site-user -s /bin/bash site-user",
            2,
        )
        actual = entry(
            "ADD_USER",
            "pid=734 uid=root auid=operator ses=8 msg='op=adding user id=1234 "
            "exe=/usr/sbin/useradd hostname=test addr=? terminal=pts/2 res=success'",
            3,
        )
        r = rows([("title", title), ("actual", actual)])
        self.assertEqual(r["title"].review_activity, ("useradd", "site-user"))
        self.assertIn("No successful", r["title"].review_note)
        self.assertEqual(
            r["actual"].review_activity, ("/usr/sbin/useradd", "account uid 1234")
        )
        self.assertFalse(r["title"].witnesses)
        self.assertFalse(r["actual"].witnesses)
        invalid = {
            **actual,
            "raw_text": actual["raw_text"].replace("res=success", "res=failed"),
        }
        self.assertFalse(rows([("failure", invalid)]))
        self.assertFalse(
            rows([("defaults", entry("PROCTITLE", "proctitle=useradd -D", 2))])
        )
        for title in (
            "useradd --shell mistaken",
            "adduser foo wheel",
            "useradd --help site",
        ):
            self.assertFalse(
                rows([("not-account", entry("PROCTITLE", "proctitle=" + title, 2))])
            )

    def test_unknown_requester_does_not_hide_recorded_success(self):
        body = (
            "pid=123 uid=0 auid=4294967295 ses=4294967295 "
            "msg='op=add-user id=994 exe=\"/usr/sbin/useradd\" terminal=? res=success'"
        )
        raw = {
            "_source_path": "data/host/var/log/audit/audit.log",
            "raw_text": f"type=ADD_USER msg=audit(1700000000.100:11): {body}",
        }
        for row in (entry("ADD_USER", body, 11), raw):
            found = rows([("u", row)])["u"]
            self.assertEqual(
                found.review_activity, ("/usr/sbin/useradd", "account uid 994")
            )
            self.assertIn("requester", found.review_note)
            self.assertFalse(found.signals or found.witnesses)
            for original, replacement in (
                ("uid=0", "uid=78"),
                ("pid=123", "pid=0"),
                ("id=994", "id=4294967295"),
                ("/usr/sbin/useradd", "/tmp/useradd"),
                ("res=success", "res=failed"),
            ):
                self.assertFalse(
                    rows(
                        [
                            (
                                "invalid",
                                row
                                | {
                                    "raw_text": row["raw_text"].replace(
                                        original, replacement
                                    )
                                },
                            )
                        ]
                    )
                )

    def test_effect_validation_stays_in_one_local_clock_domain(self):
        request = entry("EXECVE", "argc=3 a0=systemctl a1=stop a2=auditd.service", 33)
        outcome = entry(
            "SERVICE_STOP",
            'pid=1 uid=root msg=\'unit=auditd comm="systemd" exe="/usr/lib/systemd/systemd" res=success\'',
            34,
        )
        valid = rows([("r", request), ("s", outcome)])
        self.assertTrue(fragment_supports_tactic(valid["r"], valid["s"], "TA0112"))
        for change in (
            {"_source_path": "data/host/other/interpret.txt"},
            {"boot_id": "c" * 32},
            {"raw_text": outcome["raw_text"].replace("04/07/25", "04/08/25")},
        ):
            separated = rows([("r", request), ("s", outcome | change)])
            self.assertFalse(separated["r"].witnesses)
        raw = replace(
            valid["s"],
            audit_event=("host", "host", ("audit-log", "host"), "", 1000, 0, 34),
        )
        self.assertFalse(fragment_supports_tactic(valid["r"], raw, "TA0112"))

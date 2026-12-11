import unittest
from unittest.mock import patch

from oxmole.detection import collect, predict
from oxmole.event import normalize
from oxmole.linux_audit_fragments import AuditFragmentCollector
from oxmole.native_linux_audit import NativeAuditCollector
from test_linux_ausearch import entry
from test_native_linux_audit import execve, line, proctitle


FILES = ("/etc/gshadow-", "/etc/shadow", "/etc/master.passwd")


def static(records, review):
    rows = collect(records, review)
    return predict([r for r in rows if not r.review_only])


class PasswordRequestTest(unittest.TestCase):
    def test_one_original_id_per_transaction_with_preserved_operation(self):
        a = ("cat", *FILES)
        records = [
            ("title", proctitle(a)),
            ("argv", execve(a)),
            ("repeat", execve(a)),
            ("next", proctitle(a, serial=23)),
        ]
        for review in (True, False):
            for seq in (records, list(reversed(records))):
                result = static(seq, review)
                self.assertEqual(set(result["physical_id_set"]), {"argv", "next"})
                self.assertEqual(
                    set(result["ta_physical_ids"]["TA0006"]), {"argv", "next"}
                )
        rows = collect(records, True)
        for row in rows:
            if not row.review_only:
                self.assertIn("unverified", row.review_note)
                self.assertFalse(row.witnesses)

    def test_cross_system_or_explicit_history_and_separate_source(self):
        vals = [
            entry("PROCTITLE", "proctitle=sudo cat /etc/shadow~ /etc/gshadow", 12),
            entry("PROCTITLE", "proctitle=cat /etc/gshadow /etc/spwd.db", 13),
            entry(
                "EXECVE",
                "argc=4 a0=/usr/bin/cat a1=-- a2=/etc/spwd.db a3=/etc/security/opasswd",
                14,
            ),
        ]
        records = list(zip(("history", "cross", "explicit"), vals))
        records.append(
            ("other-file", vals[0] | {"_source_path": "data/host/other/ausearch.log"})
        )
        for review in (True, False):
            result = static(records, review)
            self.assertEqual(set(result["physical_id_set"]), {k for k, _ in records})
            self.assertEqual(set(result["ta_physical_ids"]), {"TA0006"})
        self.assertTrue(all(r.timestamp is None for r in collect(records, False)))

    def test_routine_tools_single_store_and_textual_mentions_never_direct(self):
        examples = [
            ("cat", "/etc/shadow"),
            ("cat", "/etc/shadow~", "/etc/shadow-"),
            ("cat", "/etc/master.passwd", "/etc/spwd.db"),
            ("cat", "/etc/shadow", "/etc/gshadow"),
            ("cat", "/etc/passwd", "/etc/shadow"),
            ("cp", *FILES),
            ("rsync", *FILES),
            ("tar", "cf", "out", *FILES),
            ("vipw", *FILES),
            ("passwd", *FILES),
            ("login", *FILES),
            ("logger", "cat", *FILES),
            ("echo", "cat", *FILES),
            ("/tmp/cat", *FILES),
            ("cat", *FILES, "/tmp/extra"),
            ("cat", "--help", *FILES),
            ("sh", "-c", "cat " + " ".join(FILES)),
            ("doas", "cat", *FILES),
        ]
        for review in (True, False):
            for i, argv in enumerate(examples):
                with self.subTest(argv=argv, review=review):
                    self.assertFalse(
                        static([("single", execve(argv, serial=i))], review)[
                            "physical_id_set"
                        ]
                    )
        separate = [
            ("one", execve(("cat", "/etc/shadow"), serial=1)),
            ("two", execve(("cat", "/etc/master.passwd"), serial=2)),
        ]
        self.assertFalse(static(separate, False)["physical_id_set"])

    def test_contradictions_and_malformed_native_parts_in_both_orders(self):
        a = ("cat", *FILES)
        bad_argv = ("true",)
        extra = line(
            "PROCTITLE", "proctitle=" + ("\0".join(a)).encode().hex() + " extra=fake"
        )
        for left, right in [
            (execve(a), proctitle(bad_argv)),
            (proctitle(a), execve(bad_argv)),
            (execve(a), execve(("cat", "/etc/shadow", "/etc/gshadow~"))),
            (
                entry("PROCTITLE", "proctitle=cat " + " ".join(FILES), 1),
                entry("PROCTITLE", "proctitle=echo nothing", 1),
            ),
        ]:
            for seq in ([("a", left), ("b", right)], [("b", right), ("a", left)]):
                for review in (True, False):
                    self.assertFalse(static(seq, review)["physical_id_set"])
        self.assertFalse(static([("malformed", extra)], False)["physical_id_set"])
        app_log = entry(
            "PROCTITLE",
            "proctitle=cat " + " ".join(FILES),
            1,
            path="data/host/mail.log",
        )
        self.assertFalse(
            static([("unrelated application", app_log)], False)["physical_id_set"]
        )

    def test_busy_stream_can_admit_a_later_request(self):
        raw = proctitle(("ordinary", "data"))
        rows = [
            (str(i), raw | {"raw_text": raw["raw_text"].replace(":22)", f":{i})")})
            for i in range(5000)
        ]
        rows.append(("later", execve(("cat", *FILES), serial=5005)))
        self.assertEqual(static(rows, False)["physical_id_set"], ["later"])

    def test_static_context_skips_full_decoder_for_unrelated_program(self):
        row = proctitle(("ordinary", "data"))
        fragment = AuditFragmentCollector(False)
        with patch.object(
            NativeAuditCollector,
            "_part",
            side_effect=AssertionError("unexpected parse"),
        ):
            fragment.feed("ordinary", normalize(row), row)
        result = []
        fragment.apply(result)
        self.assertFalse(result)

    def test_high_risk_permissions_route_only_for_investigation(self):
        for mode in ("0666", "4755", "0777", "o+w", "a+x", "go+wx", "777"):
            records = [
                (
                    "change",
                    entry("PROCTITLE", "proctitle=chmod " + mode + " work.sh", 18),
                )
            ]
            rows = collect(records, True)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].review_activity, ("chmod " + mode, "work.sh"))
            self.assertTrue(rows[0].review_only)
            self.assertFalse(
                rows[0].witnesses or static(records, False)["physical_id_set"]
            )
        for mode in ("0755", "0640", "o-w", "--reference=example", "u+x"):
            self.assertFalse(
                collect(
                    [
                        (
                            "normal",
                            entry("PROCTITLE", "proctitle=chmod " + mode + " work", 18),
                        )
                    ],
                    True,
                )
            )

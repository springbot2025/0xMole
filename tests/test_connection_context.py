"""Synthetic checks for passive connection context and its evidence boundary."""

from __future__ import annotations

import unittest

from oxmole.connection_context import connection_fact, refine_connections
from oxmole.detection import Observation
from oxmole.event import normalize


NOW = 1_718_000_000
SRC = "10.80.1.14"
DST = "198.51.100.19"


def row(name, when, state, port, *, sensor="blue", source=SRC,
        dest=DST, dest_port=443, proto="tcp", uid=None, duration=1.5, **fields):
    stats = {"orig_bytes": 0, "resp_bytes": 0} if state in {"S0", "REJ"} else {
        "orig_bytes": 160, "resp_bytes": 2210,
    }
    event = normalize({
        "_source_path": f"data/{sensor}/conn.json", "ts": NOW + when,
        "id.orig_h": source, "id.resp_h": dest, "id.orig_p": port, "id.resp_p": dest_port,
        "conn_state": state, "proto": proto, "uid": uid or f"C-{name}",
        "duration": duration, **(stats | fields),
    })
    observation = Observation(name, event.timestamp, "zeek", "", "conn", ("", ""), (), (), [])
    return observation, connection_fact(event)


def interleaved(*, after=0):
    return [
        row("opened", after + 1, "SF", 47501),
        row("timeout", after + 7, "S0", 47502),
        row("refused", after + 11, "REJ", 47503),
        row("reopened", after + 14, "S2", 47504),
    ]


def annotate(entries):
    refine_connections([(record, fact) for record, fact in entries if fact is not None])
    return [record for record, _ in entries if record.review_group]


class ConnectionContextTests(unittest.TestCase):
    def test_interleaved_roles_are_review_only(self):
        entries = interleaved()
        annotated = annotate(entries)
        self.assertEqual({item.ident for item in annotated}, {record.ident for record, _ in entries})
        self.assertEqual({item.review_role for item in annotated}, {"retry", "established"})
        self.assertEqual(len({item.review_group for item in annotated}), 1)
        for item in annotated:
            self.assertEqual(item.score, 0)
            self.assertFalse(item.signals)
            self.assertFalse(item.corroborated_signals)
            self.assertTrue(item.review_signals)
            self.assertEqual(item.review_signals[0][0], "")
            self.assertIn("Endpoint behavior is unverified.", item.review_note)
            self.assertIn("payload", item.review_activity[1])

    def test_duration_links_reconnect_without_a_raw_start_time_match(self):
        entries = [
            row("morning", 0, "SF", 47601, duration=7200, missed_bytes=50),
            row("lost", 7205, "S0", 47602),
            row("busy", 7210, "REJ", 47603),
            row("returned", 7220, "S1", 47604),
            row("midstream", 9900, "OTH", 47605),
        ]
        annotated = annotate(entries)
        self.assertEqual({item.ident for item in annotated}, {"morning", "lost", "busy", "returned"})
        self.assertIn("50 capture-missed B", annotated[0].review_activity[1])

    def test_never_joins_across_sensor_peer_service_port_or_transport(self):
        for dimension, changed in [
            ("sensor", {"sensor": "green"}),
            ("client", {"source": "10.80.1.15"}),
            ("server", {"dest": "198.51.100.20"}),
            ("port", {"dest_port": 8443}),
            ("transport", {"proto": "udp"}),
        ]:
            with self.subTest(dimension=dimension):
                entries = interleaved()[:3] + [row("unrelated", 14, "S2", 47504, **changed)]
                self.assertFalse(annotate(entries))

    def test_busy_admin_and_known_recurring_backup_are_not_excerpts(self):
        admin = [row(f"admin-{i}", i * 7, "SF", 48100 + i) for i in range(15)]
        self.assertFalse(annotate(admin))
        earlier = [row("last-week", -13000, "SF", 46509), row("yesterday", -10000, "SF", 46859)]
        self.assertFalse(annotate(earlier + interleaved()))

    def test_retries_without_bidirectional_data_or_interleaving_are_insufficient(self):
        for records in [
            interleaved()[1:3],
            interleaved()[1:3] + [row("empty", 14, "SF", 47510, orig_bytes=0),
                                  row("one-way", 18, "S1", 47511, resp_bytes=0)],
            interleaved()[1:3] + [row("first-ok", 15, "SF", 47504),
                                  row("second-ok", 18, "SF", 47505)],
            interleaved()[:2] + [row("duplicate-retry", 7, "S0", 47502, uid="C-timeout"),
                                 row("other-ok", 18, "SF", 47505)],
        ]:
            self.assertFalse(annotate(records))

    def test_excursion_has_bounded_distinct_excerpts(self):
        entries = [
            row(f"flow-{i}", i * 2, "SF" if i % 2 == 0 else "S0", 49000 + i)
            for i in range(40)
        ]
        annotated = annotate(entries)
        self.assertEqual(len(annotated), 8)
        self.assertEqual(sum(item.review_role == "established" for item in annotated), 4)
        self.assertEqual(sum(item.review_role == "retry" for item in annotated), 4)


if __name__ == "__main__":
    unittest.main()

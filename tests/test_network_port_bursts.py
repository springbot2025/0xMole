import unittest
from unittest.mock import patch

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.network_port_bursts import PortBursts


def connection(ident, second, **overrides):
    record = {"_source_path": "data/tap/conn.json", "ts": 1718000000 + second,
              "uid": ident, "proto": "tcp", "id.orig_h": "10.10.0.2", "id.orig_p": 43120,
              "id.resp_h": "10.10.0.3", "id.resp_p": 500, "conn_state": "S0", "history": "S",
              "orig_bytes": 0, "resp_bytes": 0, "orig_pkts": 1, "resp_pkts": 0,
              "missed_bytes": 0, **overrides}
    e = normalize(record)
    row = Observation(ident, e.timestamp, e.source, e.host, "conn", ("", ""), (), (), [])
    return row, e, record


def probes(count=4, **overrides):
    return [connection("P"+str(i), i*.001, **({"id.resp_p": 500+i} | overrides)) for i in range(count)]


def transfers(second=-4, **overrides):
    base = {"conn_state": "SF", "history": "ShADadFf", "id.resp_h": "8.8.8.8",
            "id.resp_p": 443, "orig_bytes": 1000000, "resp_bytes": 5000,
            "duration": 45, "orig_pkts": 900, "resp_pkts": 70}
    return [connection("T"+str(i), second, **(base | {"id.orig_p": 42001+i} | overrides))
            for i in range(2)]


def analyze(inputs):
    collector = PortBursts()
    for entry in inputs:
        collector.feed(*entry)
    collector.apply()
    return [row for row, _, _ in inputs]


class NetworkPortBursts(unittest.TestCase):
    def test_narrow_internal_probes_plus_two_concurrent_flows(self):
        rows = analyze(transfers()+probes())
        self.assertTrue(all(r.review_role == "concurrent-network-transfer" for r in rows[:2]))
        self.assertFalse(any(r.corroborated_signals or r.witnesses for r in rows[:2]))
        self.assertTrue(all([t for t, _, _ in r.corroborated_signals] == ["TA0007"] for r in rows[2:]))
        self.assertTrue(all(set(r.witnesses) == {"P0","P1","P2","P3"}-{r.ident} for r in rows[2:]))

    def test_independent_ordinary_operations_and_ambiguous_transfers(self):
        for flows in ([], transfers(-70), transfers(1), transfers(sensor="other"),
                      transfers(**{"id.orig_h":"10.10.0.5"}), transfers(service="ssl"),
                      transfers(proto="udp"), transfers(**{"id.orig_p":44555}),
                      transfers(uid="duplicate"), transfers(**{"id.resp_h":"127.0.0.1"}),
                      transfers(orig_bytes=5000,resp_bytes=1000000)):
            with self.subTest(flows=[f[2] for f in flows]):
                self.assertFalse(any(r.corroborated_signals or r.review_group for r in analyze(flows+probes())))
        self.assertFalse(any(r.review_group for r in analyze(transfers())))
        dense = analyze(probes(27))
        self.assertEqual(sum(r.review_role == "internal-port-probe" for r in dense), 8)
        self.assertFalse(any(r.corroborated_signals for r in dense))

    def test_distinct_native_attempts_and_complete_capture(self):
        for edits in ({"uid":"same"}, {"id.resp_p":80}, {"orig_bytes":50},
                      {"id.resp_h":"10.10.0.2"}, {"history":"ShD"}, {"missed_bytes":5}):
            self.assertFalse(any(r.corroborated_signals for r in analyze(transfers()+probes(**edits))))
        samples = probes()
        samples[-1] = connection("late", .08, **{"id.resp_p": 550})
        self.assertFalse(any(r.corroborated_signals for r in analyze(transfers()+samples)))
        samples[-1] = connection("split", .01, **{"id.resp_p": 550, "id.orig_p": 41555})
        self.assertFalse(any(r.corroborated_signals for r in analyze(transfers()+samples)))

    def test_limit_in_unrelated_sensor_keeps_completed_supported_observations(self):
        with patch("oxmole.network_port_bursts.MAX_CONNECTIONS", 6):
            rows = analyze(transfers()+probes()+probes(sensor="other"))
            self.assertEqual(sum(bool(r.corroborated_signals) for r in rows), 4)
            rows = analyze(transfers()+probes()+[connection("later", 6)])
            self.assertFalse(any(r.corroborated_signals for r in rows))

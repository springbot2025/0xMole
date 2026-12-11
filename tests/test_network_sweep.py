"""Recorded-state fixtures for Zeek TCP address-sweep attribution."""

import unittest

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.network_scan_context import network_scan_fact, refine_network_scans


def flow(i, **changes):
    record = {"_source_path": "data/zeek/conn.json", "uid": f"uid{i}", "ts": 1700000000 + i,
              "id.orig_h": "192.0.2.10", "id.orig_p": 51000 + i % 31, "id.resp_h": f"10.0.{i}.5",
              "id.resp_p": 443, "proto": "tcp", "conn_state": "S0", "history": "S",
              "orig_bytes": 0, "resp_bytes": 0}
    return f"record-{i}", {**record, **changes}


def hits(records):
    captured = []
    for ident, record in records:
        event = normalize(record)
        if (fact := network_scan_fact(event)) is not None:
            row = Observation(ident, event.timestamp, "zeek", "", "conn", ("", ""), (), (), [])
            captured.append((row, fact))
    refine_network_scans(captured)
    return {r.ident for r, _ in captured if ("TA0007", 83, "failed-tcp-address-sweep-on-one-service")
            in r.corroborated_signals}


class NetworkSweepTests(unittest.TestCase):
    def test_true_sliding_window_and_family_scoping(self):
        sample = [flow(i) for i in range(24)]
        self.assertEqual(hits(sample), set())
        for duration, fired in ((90, True), (91, False)):
            rows = [*sample, flow(24, ts=1700000000 + duration)]
            self.assertEqual(hits(reversed(rows)), {i for i, _ in rows} if fired else set())
        rows = [flow(i, **{"id.orig_h": "2001:db8::1", "id.resp_h": f"2001:db8:{i:x}::4"})
                for i in range(25)]
        self.assertEqual(hits(rows), {i for i, _ in rows})

    def test_neighboring_subnet_sweep_requires_order_and_two_failure_types(self):
        def ranged(i, address, mix):
            rejected = mix and i % 3 == 1
            return flow(i, **{"id.resp_h": f"10.24.2.{address}", "conn_state": "REJ" if rejected else "S0",
                              "history": "Sr" if rejected else "S"})
        self.assertEqual(len(hits([ranged(i, i + 1, True) for i in range(30)])), 30)
        self.assertFalse(hits([ranged(i, i + 1, False) for i in range(30)]))
        self.assertFalse(hits([ranged(i, (i * 7) % 31 + 1, True) for i in range(30)]))

    def test_periodic_health_checks_retries_and_established_clusters_do_not_vote(self):
        cluster = [flow(i) for i in range(30)]
        repeat = [flow(30 + i, **{"id.resp_h": f"10.0.{i}.5", "ts": 1700000400 + i}) for i in range(30)]
        self.assertFalse(hits(cluster + repeat))
        established = [flow(30 + i, **{"id.resp_h": f"10.0.{i}.5", "conn_state": "SF", "history": "ShADadFf",
                                       "service": "ssl", "resp_bytes": 300}) for i in range(30)]
        self.assertFalse(hits(cluster + established))
        self.assertFalse(hits([flow(i, **{"id.resp_h": f"10.0.{i % 3}.5"}) for i in range(60)]))
        balanced = [flow(i, conn_state="SF", history="ShADadFf") if i % 3 == 0 else flow(i)
                    for i in range(60)]
        self.assertFalse(hits(balanced))

    def test_retries_in_a_real_sweep_do_not_inflate_the_first_contact_denominator(self):
        first = [flow(i) for i in range(28)]
        retries = [flow(i + 28, **{"id.resp_h": f"10.0.{i}.5", "ts": 1700000005 + i})
                   for i in range(28)]
        repeated_line = ("second-collector-row", first[2][1].copy())
        observed = hits(first + retries + [repeated_line])
        self.assertEqual(observed, {ident for ident, _ in first + retries})

    def test_wrong_sensor_peer_port_protocol_unknown_states_and_payload_are_excluded(self):
        first = [flow(i) for i in range(24)]
        for changes in (
            {"_source_path": "data/alternate/conn.json"}, {"id.orig_h": "192.0.2.11"}, {"id.resp_p": 80},
            {"id.resp_h": "10.0.12.5"}, {"id.resp_h": "224.1.2.3"}, {"uid": "uid2"}, {"uid": "-"},
            {"proto": "udp"}, {"conn_state": "OTH"}, {"conn_state": "RSTOS0"}, {"history": "ShD"},
            {"conn_state": "REJ", "history": "S"}, {"orig_bytes": 90}, {"resp_bytes": 41},
            {"missed_bytes": 4}, {"service": "ssl"}, {"_source_path": "data/zeek/http.json"},
        ):
            with self.subTest(changes=changes):
                self.assertFalse(hits(first + [flow(24, **changes)]))


if __name__ == "__main__":
    unittest.main()

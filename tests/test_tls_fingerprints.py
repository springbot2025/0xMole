"""Tests for exact legacy Zeek server certificate fingerprint attribution."""

from __future__ import annotations

import unittest

from oxmole.detection import Timeline, collect, detect
from oxmole.event import normalize
from oxmole.network_signals import tls_fingerprint_key


NOW = 1_721_820_000
LEAF = "ab" * 32
INTERMEDIATE = "ce" * 32


def ssl(ident="tls", *, peer="tap-a", seconds=0, fingerprint=LEAF, **fields):
    data = {"server_name": "-", "resumed": "F", "established": "T", "cert_chain_fps": fingerprint}
    return ident, {"_source_path": f"data/{peer}/ssl.json", "ts": NOW + seconds, "uid": f"C-{ident}",
                   "id.orig_h": "10.15.0.9", "id.orig_p": 47182,
                   "id.resp_h": "203.0.113.73", "id.resp_p": 443, **(data | fields)}


def x509(ident="cert", *, peer="tap-a", seconds=0, fingerprint=LEAF, **fields):
    data = {"certificate.subject": "CN=203.0.113.73", "certificate.issuer": "CN=203.0.113.73",
            "basic_constraints.ca": "F", "host_cert": "T", "san.dns": "(empty)"}
    return ident, {"_source_path": f"data/{peer}/x509.json", "ts": NOW + seconds,
                   "fingerprint": fingerprint, **(data | fields)}


class LegacyTlsFingerprintTests(unittest.TestCase):
    def test_ordered_server_digest_normalization(self):
        for chain in ([LEAF.upper(), INTERMEDIATE], f"{LEAF.upper()}, {INTERMEDIATE}"):
            with self.subTest(chain=chain):
                event = normalize(ssl(fingerprint=chain)[1])
                self.assertEqual(event.fields["cert_chain_fps"], f"{LEAF} {INTERMEDIATE}")
                self.assertEqual(tls_fingerprint_key(event, "ssl"), ("zeek-cert-fp", "data/tap-a", LEAF))
        certificate = normalize(x509(fingerprint=LEAF.upper())[1])
        self.assertEqual(tls_fingerprint_key(certificate, "x509"),
                         ("zeek-cert-fp", "data/tap-a", LEAF))
        for invalid in (["not-a-leaf", LEAF], "-", "(empty)", LEAF[:40], [19, LEAF]):
            event = normalize(ssl(fingerprint=invalid)[1])
            self.assertIsNone(tls_fingerprint_key(event, "ssl"))
        self.assertIsNone(tls_fingerprint_key(normalize(x509(fingerprint=[LEAF])[1]), "x509"))

    def test_legacy_selection_requires_both_exact_observations(self):
        self.assertFalse(detect([ssl()])["physical_id_set"])
        self.assertFalse(detect([x509()])["physical_id_set"])
        selected = detect([ssl(fingerprint=f"{LEAF},{INTERMEDIATE}"), x509(seconds=15)])
        self.assertEqual(set(selected["physical_id_set"]), {"tls", "cert"})
        self.assertEqual(set(selected["ta_physical_ids"]["TA0011"]), {"tls", "cert"})

    def test_rejects_client_intermediate_out_of_time_and_other_sensor(self):
        for pair in (
            [ssl(**{"cert_chain_fps": "-", "client_cert_chain_fps": [LEAF]}), x509()],
            [ssl(fingerprint=[INTERMEDIATE, LEAF]), x509()],
            [ssl(), x509(seconds=31)],
            [ssl(), x509(peer="tap-b")],
            [ssl(), x509(fingerprint=INTERMEDIATE, id=LEAF)],
        ):
            with self.subTest(case=pair):
                self.assertFalse(detect(pair)["physical_id_set"])

    def test_same_certificate_does_not_bridge_sessions_or_their_connections(self):
        records = [
            ssl(), x509(),
            ssl("managed-named", seconds=5, server_name="management.example.test",
                **{"id.orig_p": 47183}),
            ("managed-conn", {"_source_path": "data/tap-a/conn.json", "ts": NOW + 5,
                              "uid": "C-managed-named"}),
            ssl("resumed", seconds=7, resumed="T", **{"id.orig_p": 47184}),
            ("raw-uid-collision", {"_source_path": "data/tap-a/conn.json", "ts": NOW, "uid": LEAF}),
        ]
        collected = collect(records)
        timeline = Timeline(collected)
        scoped = ("zeek-cert-fp", "data/tap-a", LEAF)
        self.assertNotIn(scoped, timeline.exact)
        self.assertNotIn(scoped, timeline.timed)
        outcome = detect(records)
        self.assertEqual(set(outcome["physical_id_set"]), {"tls", "cert"})

    def test_retains_strict_server_leaf_requirements(self):
        for fields in (
            {"host_cert": "F"},
            {"basic_constraints.ca": "T"},
            {"san.dns": "manager.example.test"},
            {"certificate.issuer": "CN=Example Test CA"},
        ):
            with self.subTest(fields=fields):
                self.assertFalse(detect([ssl(), x509(**fields)])["physical_id_set"])


if __name__ == "__main__":
    unittest.main()

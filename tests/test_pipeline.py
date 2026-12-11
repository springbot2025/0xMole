"""Tests for corroborated archive transfers and recurring normal uploads."""

from __future__ import annotations

import unittest

from oxmole.detection import detect


WHEN = 1_720_500_000
HOST = "lab-contracts-11"
IMAGE = "/opt/accounting/warehouse-sync"
SOURCE = "10.91.8.41"
DESTINATION = "203.0.113.101"


def ecar(ident, second, object_type, action, *, pid=8810, **properties):
    return ident, {"_source_path": f"data/{HOST}/ecar.json", "hostname": HOST,
                   "timestamp_ms": (WHEN + second) * 1000, "object": object_type,
                   "action": action, "pid": pid, "principal": "svc-warehouse",
                   "properties": {"image_path": IMAGE, **properties}}


def upload(name, second=65, *, src_port=51782, pid=8810, body=118204,
           peer="tap-1", conn_state="SF"):
    network = {"uid": f"Csyn-{name}", "id.orig_h": SOURCE, "id.orig_p": src_port,
               "id.resp_h": DESTINATION, "id.resp_p": 443}
    return [
        ecar(f"{name}-socket", second, "FLOW", "CONNECT", pid=pid, direction="OUTBOUND",
             src_ip=SOURCE, src_port=src_port, dst_ip=DESTINATION, dst_port=443),
        (f"{name}-request", {"_source_path": "data/tap-1/http.json", "ts": WHEN + second + 1,
                           **network, "host": "gateway.example.test", "uri": "/archive/batch",
                           "method": "PUT", "status_code": 201, "request_body_len": body}),
        (f"{name}-complete", {"_source_path": f"data/{peer}/conn.json", "ts": WHEN + second + 3,
                            **network, "conn_state": conn_state, "orig_bytes": body + 198}),
    ]


def file_events():
    return [
        ecar("source-read", 52, "FILE", "READ", file_path="/srv/contracts/restricted/renewals.parquet",
             bytes_read=243902),
        ecar("cache-created", 59, "FILE", "CREATE", file_path="/var/spool/warehouse/export.tgz",
             bytes_written=118204),
    ]


class ArchivePipelineTests(unittest.TestCase):
    def test_fresh_upload_requires_complete_cross_source_evidence(self):
        result = detect(file_events() + upload("new"))
        self.assertEqual(set(result["physical_id_set"]), {
            "source-read", "cache-created", "new-socket", "new-request", "new-complete",
        })
        self.assertIn("cache-created", result["ta_physical_ids"]["TA0009"])
        self.assertIn("new-request", result["ta_physical_ids"]["TA0010"])

    def test_repeated_documented_external_backup_route_leaves_no_candidate(self):
        earlier = (
            upload("monday", -172800, src_port=51310, pid=7002) +
            upload("tuesday", -86400, src_port=51531, pid=8008)
        )
        self.assertEqual(detect(earlier + file_events() + upload("wednesday"))["physical_id_set"], [])

    def test_rejects_same_size_upload_by_other_process(self):
        self.assertEqual(detect(file_events() + upload("unrelated", pid=8811))["physical_id_set"], [])

    def test_rejects_recycled_pid_after_original_read(self):
        lifecycle = [
            ecar("previous-exit", 54, "PROCESS", "TERMINATE"),
            ecar("replacement", 55, "PROCESS", "CREATE", command_line="warehouse-sync --summary"),
        ]
        self.assertEqual(detect(file_events() + lifecycle + upload("later"))["physical_id_set"], [])

    def test_rejects_incomplete_byte_match_and_other_sensor_corroboration(self):
        for network in [
            upload("unmatched", body=150030),
            upload("not-completed", conn_state="S0"),
            upload("other-tap", peer="tap-2"),
        ]:
            with self.subTest(request=network[1][0]):
                self.assertEqual(detect(file_events() + network)["physical_id_set"], [])

    def test_explicit_udp_flow_cannot_support_tcp_upload(self):
        network = upload("same-addresses")
        network[0][1]["properties"]["protocol"] = "udp"
        self.assertEqual(detect(file_events() + network)["physical_id_set"], [])


if __name__ == "__main__":
    unittest.main()

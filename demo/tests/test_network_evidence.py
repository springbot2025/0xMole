from itertools import islice, permutations
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from submission_agent.data_pipeline import load_scenario
from submission_agent.detection import analyze
from submission_agent.domain import Event


def observation(kind, index, fields, *, seconds=None, machine="server"):
    return Event(f"pr-{kind}-{index}", f"data/{machine}/{kind}.log", index + 1,
                 f"2026-12-01T00:00:{index if seconds is None else seconds:02}Z",
                 machine, None, None, kind, None, None, fields)


class NetworkEvidenceTests(unittest.TestCase):
    def test_ssh_burst_counts_distinct_flows_and_retains_sensor_observations(self):
        def connection(i, sensor):
            return replace(observation("network", i, {
                "SourceType": "zeek", "ZeekType": "conn", "Sensor": sensor,
                "service": "ssh", "uid": f"{sensor}-{i}", "SourceIp": "192.0.2.1",
                "SourcePort": 50000 + i, "DestinationPort": 22, "Protocol": "tcp",
                "resp_bytes": 2_000_000 if i == 3 else 4000,
            }), physical_id=f"pr-{sensor}-{i}", dst_ip="192.0.2.2")

        records = [connection(i, sensor) for i in range(4) for sensor in ("one", "two")]
        self.assertEqual(analyze(records[2:], [])["prediction"]["physical_id_set"], [])
        self.assertEqual(analyze(records, [])["prediction"]["physical_id_set"],
                         sorted(e.physical_id for e in records))

    def test_tls_fingerprint_requires_same_sensor_and_self_signed_certificate(self):
        fields = {"SourceType": "zeek", "Sensor": "one", "uid": "flow"}
        conn = replace(observation("network", 1, {
            **fields, "ZeekType": "conn", "service": "ssl", "SourceIp": "192.0.2.1",
            "DestinationPort": 443,
        }), dst_ip="192.0.2.2")
        tls = observation("tls", 2, {**fields, "established": True, "cert_chain_fps": ["fp"]})
        cert = observation("certificate", 3, {
            **fields, "fingerprint": "fp", "host_cert": True,
            "certificate.subject": "CN=fixture", "certificate.issuer": "CN=fixture",
        })
        peer = replace(cert, raw={**cert.raw, "Sensor": "two"})
        self.assertEqual(analyze([conn, tls, peer], [])["prediction"]["physical_id_set"], [])
        self.assertEqual(analyze([conn, tls, cert], [])["prediction"]["physical_id_set"], [conn.physical_id])

    def test_web_scan_deduplicates_paths_and_does_not_join_hosts(self):
        def records(*, same_path=False, separate_hosts=False):
            return [observation("web", i, {
                "Request": f"GET /missing/{0 if same_path else i}?v={i} HTTP/1.1",
                "StatusCode": 404, "SourceIp": "192.0.2.1",
            }, machine=f"server-{i % 2}" if separate_hosts else "server") for i in range(20)]

        result = analyze(list(reversed(records())), [])
        self.assertEqual(result["prediction"], {
            "ta_physical_ids": {"TA0043": ["pr-web-19"]}, "physical_id_set": ["pr-web-19"],
        })
        self.assertEqual(len(result["candidates"][0]["evidence_ids"]), 3)
        self.assertEqual(analyze(records(same_path=True), [])["candidates"], [])
        self.assertEqual(analyze(records(separate_hosts=True), [])["candidates"], [])

    def test_dns_requires_distinct_payloads_from_same_client(self):
        permutations_of_prefix = islice(permutations("abcdef"), 12)
        payloads = ["".join(prefix) + "0123456789ghijklmnopqrstuvwxyz" for prefix in permutations_of_prefix]

        def records(*, same_payload=False, separate_clients=False):
            return [observation("dns", i, {
                "query": f"{payloads[0] if same_payload else payload}.{payloads[0]}.example.invalid.",
                "SourceIp": f"192.0.2.{i + 1}" if separate_clients else "192.0.2.1",
            }) for i, payload in enumerate(payloads)]

        self.assertEqual(analyze(records(), [])["prediction"], {
            "ta_physical_ids": {"TA0010": ["pr-dns-11"]}, "physical_id_set": sorted(f"pr-dns-{i}" for i in range(12)),
        })
        self.assertEqual(analyze(records(same_payload=True), [])["candidates"], [])
        self.assertEqual(analyze(records(separate_clients=True), [])["candidates"], [])

    def test_rotated_files_keep_their_indexed_path_and_source(self):
        with TemporaryDirectory() as root:
            scene = Path(root)
            data = scene / "data/server"
            data.mkdir(parents=True)
            (data / "web_access.log.2").write_text(
                '192.0.2.1 - - [01/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 404 1\n')
            (data / "syslog.log.1").write_text(
                '<13>1 2026-12-01T00:00:00Z server sshd 123 - - Session message\n')
            index = {f"pr-{name}": {"filepath": f"data/server/{name}", "linenumber": 1}
                     for name in ("web_access.log.2", "syslog.log.1")}
            (scene / "Label_Index.json").write_text(json.dumps(index))
            web, syslog = load_scenario(scene)
        self.assertEqual((web.event_type, web.filepath), ("web", "data/server/web_access.log.2"))
        self.assertEqual((syslog.event_type, syslog.filepath), ("syslog", "data/server/syslog.log.1"))

    def test_web_script_needs_same_host_audit_and_prior_post(self):
        def web(index, request):
            return observation("web", index, {"Request": request + " HTTP/1.1",
                                               "StatusCode": 200, "SourceIp": "192.0.2.1"})

        events = [
            web(1, "POST /submit"),
            web(2, "GET /uploads/fixture.php?a=1"),
            web(3, "GET /uploads/fixture.php?a=2"),
        ]
        switch = {"Application": "su", "Message": "Successful su for analyst by www-data"}
        self.assertEqual(analyze(events, [])["prediction"]["physical_id_set"], [])
        foreign = observation("syslog", 4, switch, machine="other")
        self.assertEqual(analyze([*events, foreign], [])["prediction"]["physical_id_set"], [])
        local = observation("syslog", 4, switch)
        self.assertEqual(analyze([*events, local], [])["prediction"]["physical_id_set"],
                         ["pr-web-1", "pr-web-2"])

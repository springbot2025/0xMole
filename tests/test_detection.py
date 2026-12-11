"""Focused regressions for identity boundaries and input record numbering."""

import json
import random
import string
import tempfile
import unittest
from pathlib import Path

from oxmole.detection import Observation, Timeline, detect, predict
from oxmole.runner import load_indexed_records


class DetectionTests(unittest.TestCase):
    @staticmethod
    def windows_auth(ident, second, account, address="192.0.2.40", host="finance-12",
                     success=False, substatus="0xc000006a"):
        event_id = 4624 if success else 4625
        fields = {"TargetUserName": account, "TargetDomainName": "EXAMPLE",
                  "IpAddress": address, "LogonType": "3", "Status": "0xc000006d",
                  "SubStatus": substatus}
        details = "".join(f'<Data Name="{key}">{value}</Data>' for key, value in fields.items())
        return ident, {"_source_path": f"data/{host}/windows_event_security.xml",
                       "raw_text": f'<Event><System><EventID>{event_id}</EventID>'
                       f'<Computer>{host}.example.test</Computer>'
                       f'<TimeCreated SystemTime="2026-07-12T07:00:{second:02}Z"/>'
                       f'</System><EventData>{details}</EventData></Event>'}

    def test_authentication_follows_diverse_failures_on_same_endpoint(self):
        failures = [self.windows_auth(f"failure-{n}", n, f"analyst-{n}") for n in range(1, 6)]
        ordinary = [
            self.windows_auth("other-endpoint", 15, "analyst-1", host="finance-90", success=True),
            self.windows_auth("other-source", 16, "analyst-1", address="192.0.2.41", success=True),
            self.windows_auth("other-account", 17, "analyst-9", success=True),
            self.windows_auth("disabled", 18, "analyst-8", substatus="0xc0000072"),
        ]
        self.assertEqual(detect(failures + ordinary)["physical_id_set"], [])
        result = detect(failures + ordinary + [
            self.windows_auth("matching-success", 25, "analyst-1", address="::ffff:192.0.2.40",
                              success=True)
        ])
        self.assertEqual(set(result["physical_id_set"]), {
            "matching-success", *(ident for ident, _ in failures),
        })
        self.assertIn("failure-1", result["ta_physical_ids"]["TA0006"])

    def test_ssh_authentication_distinguishes_hosts_in_one_collector(self):
        def ssh(ident, second, account, host, outcome):
            return ident, {"_source_path": "data/collector/syslog.log",
                           "raw_text": f"<86>1 2026-08-04T07:12:{second:02}Z {host} "
                           f"sshd 2803 - - {outcome} password for {account} "
                           "from 198.51.100.78 port 45090 ssh2"}

        failures = [ssh(f"denied-{n}", n, f"user-{n}", "linux-12", "Failed")
                    for n in range(1, 6)]
        other = ssh("unrelated", 16, "user-1", "linux-90", "Accepted")
        self.assertEqual(detect(failures + [other])["physical_id_set"], [])
        result = detect(failures + [other, ssh("match", 18, "user-1", "linux-12", "Accepted")])
        self.assertIn("match", result["physical_id_set"])
        self.assertNotIn("unrelated", result["physical_id_set"])

    def test_lifecycle_stops_at_pid_reuse(self):
        key = ("pid", "lab-host", "1425")

        def row(ident, time, kind, image, signals=None):
            return Observation(ident, time, "ecar", "lab-host", kind,
                               (image, ""), (key,), (), signals or [])

        rows = [
            row("first", 100, "process", "/opt/service", [("TA0002", 88, "test-signal")]),
            row("first-end", 1000, "process_end", "/opt/service"),
            row("second", 1500, "process", "/opt/service"),
            row("second-end", 1510, "process_end", "/opt/service"),
        ]
        self.assertEqual(Timeline(rows).lifecycle(rows, rows[0], key), [0, 1])
        self.assertEqual(set(predict(rows)["physical_id_set"]), {"first", "first-end"})

    def test_zeek_chain_uses_exact_identity(self):
        def zeek(ident, name, **fields):
            return ident, {"_source_path": f"data/sensor/{name}.json", "ts": 1700000000,
                           **fields}

        fields = {"certificate.subject": "CN=203.0.113.20",
                  "certificate.issuer": "CN=203.0.113.20", "host_cert": True,
                  "basic_constraints.ca": False, "san.dns": []}
        rows = [
            zeek("cert", "x509", id="file-a", **fields),
            zeek("file", "files", fuid="file-a", conn_uids=["connection-a"]),
            zeek("tls", "ssl", uid="connection-a", cert_chain_fuids=["file-a"],
                 established=True, resumed=False, **{"id.resp_p": 443}),
            zeek("conn", "conn", uid="connection-a"),
            zeek("other", "conn", uid="connection-b"),
            zeek("standalone-cert", "x509", id="different-cert", **fields),
            ("other-sensor", {"_source_path": "data/east-tap/conn.json",
                              "ts": 1700000000, "uid": "connection-a"}),
        ]
        result = detect(rows)
        self.assertEqual(set(result["physical_id_set"]), {"cert", "file", "tls", "conn"})
        self.assertIn("cert", result["ta_physical_ids"]["TA0011"])

    def test_dns_burst_requires_distinct_labels_and_successful_answers(self):
        rng = random.Random(7306)
        labels = ["".join(rng.choices(string.ascii_lowercase + "234567", k=48))
                  for _ in range(4)]

        def dns(ident, seconds, label, ip="198.51.100.19", answer="NOERROR"):
            return ident, {"_source_path": "data/tap-north/dns.json",
                           "ts": 1700000000 + seconds, "id.orig_h": ip,
                           "id.resp_h": "192.0.2.53", "qtype_name": "TXT",
                           "query": f"{label}.edge.example.test", "rcode_name": answer}

        repeated = [dns(f"repeat-{n}", n, labels[0]) for n in range(7)]
        unanswered = [dns(f"nxdomain-{n}", n, label, answer="NXDOMAIN")
                      for n, label in enumerate(labels)]
        split_origins = [dns(f"split-{n}", n, label, ip=f"198.51.100.{20 + n}")
                         for n, label in enumerate(labels)]
        self.assertEqual(detect(repeated)["physical_id_set"], [])
        self.assertEqual(detect(unanswered)["physical_id_set"], [])
        self.assertEqual(detect(split_origins)["physical_id_set"], [])
        expected = [dns(f"burst-{n}", n, label) for n, label in enumerate(labels)]
        result = detect(expected + split_origins)
        self.assertEqual(set(result["physical_id_set"]), {ident for ident, _ in expected})
        self.assertIn("TA0011", result["ta_physical_ids"])

    def test_linux_audit_change_requires_an_observed_artifact(self):
        def file_record(ident, action, actor, target):
            return ident, {"_source_path": "data/linux-23/ecar.json",
                           "timestamp_ms": 1700000000000, "hostname": "linux-23",
                           "object": "file", "action": action,
                           "properties": {"image_path": actor, "file_path": target}}

        audit_log = "/var/log/audit/audit.log"
        result = detect([
            file_record("audit-service", "write", "/usr/sbin/auditd", audit_log),
            file_record("ordinary", "truncate", "/tmp/helper", "/var/tmp/tool.log"),
            file_record("audit-tamper", "truncate", "/tmp/helper", audit_log),
        ])
        self.assertEqual(result["physical_id_set"], ["audit-tamper"])
        self.assertEqual(result["ta_physical_ids"]["TA0112"], ["audit-tamper"])

    def test_windows_admin_share_requires_successful_write_access(self):
        def access(ident, mask, keywords):
            flags = f"<Keywords>{keywords}</Keywords>" if keywords else ""
            return ident, {"_source_path": "data/desktop-14/windows_event_security.xml",
                           "raw_text": r'<Event><System><EventID>5145</EventID>'
                           + flags + r'<Computer>desktop-14</Computer></System>'
                           r'<EventData><Data Name="ShareName">\\*\ADMIN$</Data>'
                           r'<Data Name="RelativeTargetName">Temp\staged.exe</Data>'
                           r'<Data Name="IpAddress">192.0.2.17</Data>'
                           f'<Data Name="AccessMask">{mask}</Data></EventData></Event>'}

        result = detect([
            access("read", "0x1", "0x8020000000000000"),
            access("denied", "0x2", "0x8010000000000000"),
            access("unknown", "0x2", ""),
            access("write", "0x2", "0x8020000000000000"),
        ])
        self.assertEqual(result["physical_id_set"], ["write"])
        self.assertEqual(result["ta_physical_ids"]["TA0008"], ["write"])

    def test_service_requires_staged_exact_binary_and_controller_launch(self):
        def event(ident, code, second, fields, provider="sysmon", host="test-01"):
            raw = (f"<Event><System><Provider Name='{provider}'/><EventID>{code}</EventID>"
                   f"<TimeCreated SystemTime='2026-08-04T07:00:{second:02}Z'/>"
                   f"<Computer>{host}</Computer></System><EventData>"
                   + "".join(f"<Data Name='{name}'>{value}</Data>" for name, value in fields.items())
                   + "</EventData></Event>")
            return ident, {"_source_path": f"data/{host}/windows_event_{provider}.xml",
                           "raw_text": raw}

        binary = r"C:\Windows\System32\example-worker.exe"
        shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        controller = r"C:\Windows\System32\services.exe"
        trace = [
            event("materialized", 11, 1, {"Image": shell, "TargetFilename": binary}),
            event("registration", 7045, 3, {"ServiceName": "ExampleWorker", "ImagePath": binary,
                                            "StartType": "auto start"}, provider="system"),
            event("settings", 13, 4, {"Image": controller, "TargetObject":
                  r"HKLM\System\CurrentControlSet\Services\ExampleWorker\Start"}),
        ]
        wrong_host = event("other-host", 1, 5, {"Image": binary, "ParentImage": controller},
                           host="test-02")
        self.assertEqual(detect(trace + [wrong_host])["physical_id_set"], ["materialized"])
        launch = event("launched", 1, 5, {"Image": binary, "ParentImage": controller})
        output = detect(trace + [wrong_host, launch])
        self.assertEqual(set(output["physical_id_set"]), {"materialized", "registration", "settings",
                                                         "launched"})
        self.assertIn("registration", output["ta_physical_ids"]["TA0003"])

    def test_same_executable_path_is_not_process_identity(self):
        key = ("artifact", "lab-host", "c:/windows/system32/net.exe")
        rows = [Observation("seed", 100, "windows", "lab-host", "process",
                            ("net.exe", ""), (key,), (), [("TA0007", 89, "test-signal")]),
                Observation("benign", 101, "windows", "lab-host", "process",
                            ("net.exe", ""), (key,), (), [])]
        self.assertEqual(predict(rows)["physical_id_set"], ["seed"])

    def test_loader_indexes_multiline_xml_and_bash_without_preamble(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = root / "data"
            data.mkdir()
            # Put the opening XML tag across a reader chunk boundary.
            padding = " " * (256 * 1024 - 3)
            (data / "a.xml").write_text(
                padding + "<Event><System>one</System></Event>\n"
                "<Event>\n<System>two</System>\n</Event>", encoding="utf-8"
            )
            (data / "a.bash_history").write_text(
                "unindexed preamble\n#1700000000\necho first\n#1700000001\necho second\n",
                encoding="utf-8",
            )
            index = root / "Label_Index.json"
            index.write_text(json.dumps({
                "xml-2": {"filepath": "data/a.xml", "linenumber": 2},
                "bash-1": {"filepath": "data/a.bash_history", "linenumber": 1},
            }), encoding="utf-8")
            records = dict(load_indexed_records(index, data))
            self.assertIn("two", records["xml-2"]["raw_text"])
            self.assertEqual(records["bash-1"]["raw_text"], "echo first")


if __name__ == "__main__":
    unittest.main()

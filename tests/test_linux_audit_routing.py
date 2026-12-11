import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import unittest

from oxmole.detection import Observation, collect
from oxmole.hybrid import _validate
from oxmole.investigator import EvidenceReview, investigate
from oxmole.runner import load_indexed_records


class LinuxAuditRouting(unittest.TestCase):
    def test_generic_audit_lane_has_one_slot_and_requires_two_matching_reviews(self):
        rows = []
        for i in range(3):
            root, witness = f"mutate-{i}", f"program-{i}"
            for j, name in enumerate((root, witness)):
                rows.append(Observation(name, 100.+j, "text", "host", "audit", ("custom program", "/observed/path"),
                             (), (), [], review_only=True, host_identity="host",
                             audit_event=("host","host",("audit","host"),"boot","100","0",str(i*2+j))))
            rows[-2].witnesses = (witness,)
            rows[-2].review_role = "audit-operation-review"
            rows[-2].review_signals = [("", 60, "audit-operation-review")]
        baseline = {"physical_id_set": [], "ta_physical_ids": {}}
        def replay(final_tactic):
            phases = []
            class Client:
                def review(self, _, payload, **kwargs):
                    packet = json.loads(payload)
                    phases.append(packet["phase"])
                    root = packet["events"][0]
                    tactic = final_tactic if packet["phase"] == "final" else "TA0003"
                    return {"findings": [{"id": root["id"], "support": root["links"],
                                          "tactic": tactic, "confidence": "high"}]}
            with ThreadPoolExecutor(max_workers=1) as pool:
                result, stats = investigate(rows, baseline, Client(), monotonic()+30, pool, True, None)
            self.assertEqual(stats["screen_batches"], 1)
            self.assertIn("final", phases)
            return result
        self.assertEqual(replay("TA0003")["physical_id_set"], ["mutate-0"])
        self.assertEqual(replay("TA0005"), baseline)

    def test_indexed_native_audit_keeps_source_and_identity(self):
        with TemporaryDirectory() as place:
            root = Path(place)
            data = root / "data"
            (data / "SensorA").mkdir(parents=True)
            lines = [
                'type=SYSCALL msg=audit(1760000001.123:22): arch=c000003e syscall=59 success=yes exit=0 '
                'pid=200 ppid=155 auid=1001 ses=8 tty=(none) exe="/usr/bin/tar"',
                'type=EXECVE msg=audit(1760000001.123:22): argc=4 a0="tar" a1="-czf" '
                'a2="/tmp/Record-A.tgz" a3="/home/PersonA"',
            ]
            (data / "SensorA" / "audit.log").write_text("\n".join(lines), encoding="utf-8")
            index = root / "Label_Index.json"
            index.write_text(json.dumps({
                "kernel": {"filepath": "SensorA\\audit.log", "linenumber": 1},
                "argv": {"filepath": "data/SensorA/audit.log", "linenumber": 2}
            }), encoding="utf-8")
            records = list(load_indexed_records(index, data))
            self.assertEqual({r["_source_path"] for _, r in records}, {"data/SensorA/audit.log"})
            rows = {row.ident: row for row in collect(records, True)}
            self.assertEqual(rows["argv"].witnesses, ("kernel",))

    def test_json_lines_reach_production_collector(self):
        doc = {"@timestamp": "2025-03-04T15:16:17Z", "host": {"name": "SensorA"},
               "auditd": {"sequence": 123, "result": "success", "data": {"syscall": "execve"}},
               "event": {"module": "auditd", "action": "executed", "outcome": "success"},
               "process": {"pid": 33, "parent": {"pid": 10}, "executable": "/bin/touch",
                           "command_line": "touch -m -t 197001010000 /home/ExampleFile"},
               "user": {"name": "root"}}
        with TemporaryDirectory() as place:
            root = Path(place)
            data = root / "data"
            (data / "SensorA").mkdir(parents=True)
            index = root / "Label_Index.json"
            for suffix in ("json", "jsonl", "ndjson"):
                with self.subTest(suffix=suffix):
                    name = f"SensorA/auditbeat.{suffix}"
                    (data / name).write_text(json.dumps(doc) + "\n", encoding="utf8")
                    index.write_text(json.dumps({"original-id": {"filepath": name, "linenumber": 1}}))
                    rows = collect(load_indexed_records(index, data), True)
                    self.assertEqual([(r.ident, r.source, r.host, r.operation) for r in rows],
                                     [("original-id", "ecar", "sensora", "create")])

    def test_verified_evidence_can_be_retrieved_after_first_packet(self):
        scope = ("collector", "host", ("audit", "host"), "boot")
        def audit(i, scope=scope, serial=1):
            return Observation(str(i), 320.0 + serial, "text", "host", "audit", ("reader", "/target"),
                               (), (), [], host_identity="host", audit_event=(*scope, 320, 0, serial))
        rows = [audit(i) for i in range(10)] + [audit(10, serial=2), audit(11, scope=(*scope[:3], "otherboot"))]
        rows[0].witnesses = tuple(str(i) for i in range(1, 12))
        rows[10].timestamp = None
        review = EvidenceReview(rows, {"physical_id_set": []})
        lane = review.start([0])
        payload, evidence = review.frame(lane, "screen")
        doc = json.loads(payload)["events"][0]
        self.assertEqual(next(e["t"] for e in json.loads(payload)["events"] if e["id"] == "e11"), 320.0)
        self.assertIn("same syscall", doc["audit_support"].values())
        self.assertEqual(doc["audit_support"]["e11"], "separate audit event")
        self.assertNotIn(11, lane.indices)
        same = next(alias for alias, reason in doc["audit_support"].items() if reason == "same syscall")
        finding = {"id": "e1", "confidence": "high", "tactic": "TA0006", "support": [same]}
        self.assertFalse(_validate({"findings": [finding]}, evidence)[0])
        finding["support"] = ["e11"]
        self.assertEqual(_validate({"findings": [finding]}, evidence)[0], [(0, "TA0006")])
        aliases = {f"e{i+1}": i for i in lane.indices}
        for tool in ("trace", "neighbors", "timeline", "literal"):
            request = {"tool": tool, "anchor": "e1"}
            if tool == "literal":
                request["text"] = "/target"
            discovered = review.tools.query(request, aliases, deadline=monotonic()+2)
            self.assertTrue(discovered)
            self.assertTrue(set(discovered).isdisjoint(lane.indices))
            self.assertNotIn(11, discovered)

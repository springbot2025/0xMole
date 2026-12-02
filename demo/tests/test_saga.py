from dataclasses import replace
import unittest

from demo.prepare_saga import project
from submission_agent.agent.explore import exploration_candidates
from submission_agent.correlation import EvidenceIndex
from submission_agent.data_pipeline import _event
from submission_agent.detection import analyze


_EPOCH = 1_700_000_000
_PARENT = {"UUID": "parent", "Name": "parent.exe", "Pid": 100}
_PROCESS = {"UUID": "child", "Name": "powershell.exe", "Pid": 200,
            "Cmdline": "powershell.exe -EncodedCommand ZGVtbw=="}


def record(relation, source, destination=None, seconds=0):
    return project({"relation": relation, "srcNode": source, "dstNode": destination,
                    "timestamp": _EPOCH + seconds, "label": "discarded"})


def normalized(physical_id, raw, line=1):
    return _event(physical_id, "data/ecar.json", line, raw)


class SagaTests(unittest.TestCase):
    def test_creation_owns_followup_with_current_and_legacy_start_records(self):
        create = normalized("create", record("Process Create", _PARENT, _PROCESS))
        start_raw = record("Process Start", _PROCESS, seconds=2)
        network = normalized("network", record("TCP Connect", _PROCESS, {
            "Type": "Network", "UUID": "connection", "Dstaddress": "192.0.2.1", "Port": 443,
        }, seconds=3))
        self.assertEqual(create.raw["EventID"], 1)
        self.assertEqual(create.parent_process_key, "SAGA-Patchwork:parent")
        self.assertEqual(create.command_line, _PROCESS["Cmdline"])
        self.assertNotIn("label", create.raw)
        self.assertEqual(start_raw["action"], "START")

        for raw in (start_raw, {**start_raw, "action": "CREATE"}):
            with self.subTest(action=raw["action"]):
                start = normalized("start", raw)
                self.assertEqual(start.event_type, "process_start")
                self.assertNotIn("EventID", start.raw)
                self.assertEqual(create.process_key, start.process_key)
                self.assertIsNone(start.parent_process_key)
                self.assertEqual(EvidenceIndex([start]).owner(network), start)
                self.assertEqual(EvidenceIndex([start, create]).owner(network), create)
                ended = replace(start, event_type="process_exit")
                self.assertIsNone(EvidenceIndex([create, start, ended]).owner(network))
                result = analyze([start, network, create], [])
                self.assertEqual(result["prediction"], {"physical_id_set": ["create", "network"],
                                                        "ta_physical_ids": {"TA0002": ["create"]}})

    def test_directory_enumeration_submits_creation_and_one_representative(self):
        child = {**_PROCESS, "Cmdline": "powershell.exe fixture.ps1"}
        create = normalized("create", record("Process Create", _PARENT, child))
        start = normalized("start", record("Process Start", child, seconds=2))
        queries = []
        for i in range(512):
            raw = record("QueryDirectory", child, {"Type": "File", "UUID": f"file-{i}",
                        "Path": "C:/Users/fixture", "Name": f"folder-{i}"}, seconds=3)
            # This burst straddles a whole-second boundary. Mix in the old projection format.
            raw["timestamp_ms"] += -100 if i < 256 else 100
            if i % 2:
                raw["action"] = "QUERY"
            queries.append(normalized(f"query-{i}", raw, i + 3))
        self.assertEqual(queries[0].raw["action"], "QUERY_DIRECTORY")
        self.assertEqual(queries[1].process_key, create.process_key)
        analysis = analyze([start, create, *reversed(queries)], [])
        self.assertEqual(analysis["prediction"]["physical_id_set"], ["create", "query-256"])
        self.assertEqual(analysis["prediction"]["ta_physical_ids"], {"TA0009": ["create", "query-256"]})
        self.assertEqual(len(analysis["candidates"]), 2)
        self.assertEqual(set(analysis["candidates"][1]["evidence_ids"]), {"create", "query-256", "query-384"})

        invalid_groups = (
            queries[:-1],
            [replace(e, raw={**e.raw, "FilePath": r"c:\users\fixture\same" if i % 2
                             else "C:/Users/Fixture/./SAME"}) for i, e in enumerate(queries)],
            [*queries[:256], *(replace(e, hostname="other") for e in queries[256:])],
            [*queries[:256], *(replace(e, raw={**e.raw, "ProcessGuid": "different"}) for e in queries[256:])],
            [*queries[:256], *(replace(e, timestamp="2023-11-14T22:13:24Z") for e in queries[256:])],
            [replace(e, raw={**e.raw, "action": "QUERY"}) for e in queries],
        )
        for case, group in enumerate(invalid_groups):
            with self.subTest(case=case):
                self.assertEqual(analyze([create, *group], [])["candidates"], [])

    def test_registry_only_expands_meaningful_mutations(self):
        create = normalized("create", record("Process Create", _PARENT, _PROCESS))
        records = [create]
        for name, relation, key, value in (
            ("open", "RegOpenKey", r"HKLM\Software\Fixture", None),
            ("close", "RegCloseKey", r"HKLM\Software\Fixture", None),
            ("query", "RegQueryValue", r"HKLM\Software\Fixture", "1"),
            ("routine-write", "RegSetValue", r"HKLM\System\Services\bam\State", None),
            ("data-only-write", "RegSetValue", r"HKLM\Software\Fixture\Counter", "1"),
            ("run-write", "RegSetValue", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Fixture", "fixture.exe"),
            ("add", "RegCreateKey", r"HKLM\Software\Fixture", None),
            ("remove", "RegDeleteValue", r"HKLM\Software\Fixture\Value", None),
        ):
            raw = record(relation, _PROCESS, {"Type": "Registry", "Key": key, "Value": value}, seconds=3)
            records.append(normalized(name, raw, len(records) + 1))

        result = analyze(records, [])
        candidates = {c["physical_id"]: c for c in result["candidates"]}
        self.assertEqual(set(candidates), {"create", "add", "remove", "run-write"})
        self.assertIn("3 条常规注册表", " ".join(candidates["create"]["reasons"]))
        for pid in ("add", "remove", "run-write"):
            self.assertEqual(candidates[pid]["evidence_ids"], [pid, "create"])
        self.assertEqual(result["prediction"]["physical_id_set"], [])
        samples = exploration_candidates(records, {"create"})
        self.assertTrue(samples)
        self.assertTrue({c["physical_id"] for c in samples} <= {"add", "remove", "run-write"})

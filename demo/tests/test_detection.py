from dataclasses import replace
import unittest

from demo.detection import analyze, apply_reviews
from demo.models import Event


def event(physical_id, *, kind="process", host="workstation.example", key="process-a",
          command="powershell.exe -EncodedCommand ZGVtby1vbmx5", destination=None,
          timestamp="2026-12-01T00:00:00Z"):
    return Event(physical_id=physical_id, filepath="data/events.json", linenumber=1,
                 timestamp=timestamp, hostname=host, process_key=key, parent_process_key=None,
                 event_type=kind, command_line=command, dst_ip=destination,
                 raw={"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                      "EventID": 1 if kind == "process" else 3, "CommandLine": command,
                      "DestinationPort": 443})


def network(physical_id="pr-net", **kwargs):
    return event(physical_id, kind="network", command=None, destination="192.0.2.10",
                 timestamp="2026-12-01T00:00:10Z", **kwargs)


class DetectionTests(unittest.TestCase):
    def test_normal_powershell_and_keyword_only_are_not_alerts(self):
        events = [event("pr-normal", command="powershell.exe Get-Date"),
                  event("pr-text", command="echo powershell -EncodedCommand data")]
        events[1] = replace(events[1], raw={"Image": "cmd.exe"})
        self.assertEqual(analyze(events, [])["prediction"],
                         {"ta_physical_ids": {}, "physical_id_set": []})

    def test_strong_seed_and_same_process_network_are_selected(self):
        result = analyze([event("pr-seed"), network()], [])
        self.assertEqual(result["prediction"]["physical_id_set"], ["pr-net", "pr-seed"])
        self.assertEqual(result["prediction"]["ta_physical_ids"], {"TA0002": ["pr-seed"]})
        self.assertEqual(result["selection"]["greedy_ids"], ["pr-net"])
        self.assertEqual(len(result["actions"]), 2)

    def test_network_needs_host_process_and_bounded_known_time(self):
        events = [event("pr-seed"), network("pr-other-host", host="other.example"),
                  network("pr-other-process", key="process-b"),
                  replace(network("pr-old"), timestamp="2026-12-01T01:00:00Z"),
                  replace(network("pr-missing"), timestamp=None),
                  replace(network("pr-naive"), timestamp="2026-12-01T00:00:10")]
        self.assertEqual(analyze(events, [])["prediction"]["physical_id_set"], ["pr-seed"])

    def test_same_action_does_not_cause_unbounded_expansion(self):
        result = analyze([event("pr-seed"), network("pr-net-a"), network("pr-net-b")], [])
        self.assertEqual(result["selection"]["greedy_ids"], ["pr-net-a"])
        self.assertEqual(result["selection"]["rejected_ids"], ["pr-net-b"])

    def test_all_high_confidence_records_remain_even_when_action_is_covered(self):
        result = analyze([event("pr-seed-a"), event("pr-seed-b")], [])
        self.assertEqual(result["selection"]["mandatory_ids"], ["pr-seed-a", "pr-seed-b"])
        self.assertEqual(len(result["actions"]), 1)

    def test_real_engine_hit_owns_seed_and_preserves_evidence(self):
        result = analyze([event("pr-seed")], [{"physical_id": "pr-seed", "rule_id": "r1",
            "title": "Demo", "level": "high", "tactics": ["TA0002"]}])
        self.assertEqual(result["candidates"][0]["source"], "zircolite")
        self.assertEqual(result["candidates"][0]["evidence_ids"], ["pr-seed"])
        self.assertEqual(result["candidates"][0]["score"], 0.95)

    def test_ta_limit_and_deterministic_order(self):
        result = analyze([event(f"pr-{i}", key=f"process-{i}") for i in range(4)], [])
        self.assertEqual(result["prediction"]["ta_physical_ids"]["TA0002"],
                         ["pr-0", "pr-1", "pr-2"])
        self.assertEqual(len(result["prediction"]["physical_id_set"]), 4)

    def test_review_cannot_drop_mandatory_seed_and_reselects_medium(self):
        original = analyze([event("pr-seed"), network()], [])
        result = apply_reviews(original, [
            {"candidate_id": "pr-seed", "decision": "exclude", "evidence_ids": ["pr-seed"]},
            {"candidate_id": "pr-net", "decision": "exclude", "evidence_ids": ["pr-net"]},
        ])
        self.assertEqual(result["prediction"]["physical_id_set"], ["pr-seed"])
        self.assertEqual(original["prediction"]["physical_id_set"], ["pr-net", "pr-seed"])

    def test_ta_evidence_does_not_implicitly_enter_attack_id_set(self):
        original = analyze([event("pr-seed"), network("pr-net-a"), network("pr-net-b")], [])
        result = apply_reviews(original, [{"candidate_id": "pr-net-b", "decision": "support",
                                         "evidence_ids": ["pr-net-b"], "tactics": ["TA0010"]}])
        self.assertEqual(result["prediction"]["ta_physical_ids"]["TA0010"], ["pr-net-b"])
        self.assertNotIn("pr-net-b", result["prediction"]["physical_id_set"])

    def test_unknown_engine_id_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze([event("pr-seed")], [{"physical_id": "pr-invented"}])


if __name__ == "__main__":
    unittest.main()

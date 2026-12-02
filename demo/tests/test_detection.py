from dataclasses import replace
import unittest

from submission_agent.correlation import EvidenceIndex
from submission_agent.detection import analyze
from submission_agent.agent.review import apply_reviews, review_candidates
from submission_agent.scoring import reselect
from submission_agent.domain import Event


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
    def test_remote_interpreter_needs_attributed_executable_write(self):
        root = replace(event("root", key="root"), raw={
            "SourceType": "sysmon", "Image": "C:/Windows/System32/cmd.exe",
            "ParentImage": "C:/Windows/System32/OpenSSH/sshd.exe"})
        child = replace(event("child", key="child", timestamp="2026-12-01T00:00:01Z"),
                        parent_process_key="workstation.example:root",
                        raw={"SourceType": "sysmon", "Image": "C:/Tools/tool.exe"})
        artifact = replace(event("artifact", kind="other", key="child", timestamp="2026-12-01T00:00:02Z"),
                           raw={"SourceType": "sysmon", "EventID": 11, "TargetFilename": "C:/Temp/fixture.js"})
        self.assertEqual(analyze([root, child], [])["prediction"]["physical_id_set"], [])
        unrelated = replace(artifact, process_key="other")
        self.assertEqual(analyze([root, child, unrelated], [])["prediction"]["physical_id_set"], [])
        self.assertEqual(analyze([root, child, artifact], [])["prediction"]["physical_id_set"],
                         ["artifact", "child", "root"])

    def test_sysmon_can_corroborate_download_sideload_without_ecar(self):
        directory = "C:/Users/user/Downloads/tool/"
        program = directory + "tool.exe"
        start = replace(event("start", command=None), raw={"Image": program, "SourceType": "sysmon"})
        module = replace(event("module", kind="other", command=None), raw={
            "SourceType": "sysmon", "EventID": 7, "Image": program, "ImageLoaded": directory + "version.dll"})
        prediction = analyze([start, module], [])["prediction"]
        self.assertEqual(prediction["physical_id_set"], ["module", "start"])
        self.assertEqual(prediction["ta_physical_ids"]["TA0005"], ["module"])
        ordinary = replace(module, raw={**module.raw, "ImageLoaded": directory + "app.dll"})
        self.assertEqual(analyze([start, ordinary], [])["prediction"]["physical_id_set"], [])

    def test_tactic_top_three_use_evidence_location_for_equal_scores(self):
        starts = [event(f"start-{i}", key=f"process-{i}") for i in range(4)]
        starts = [replace(start, linenumber=i + 1, raw={**start.raw, "SourceType": "ecar"})
                  for i, start in enumerate(starts)]
        flows = [network(f"flow-{i}", key=f"process-{i}") for i in range(4)]
        flows = [replace(flow, raw={**flow.raw, "SourceType": "sysmon" if i == 3 else "ecar"})
                 for i, flow in enumerate(flows)]
        expected = ["start-3", "start-0", "start-1"]
        self.assertEqual(analyze(starts + flows, [])["prediction"]["ta_physical_ids"]["TA0002"], expected)
        renamed = [replace(record, physical_id=f"renamed-{i}") for i, record in enumerate(reversed(starts + flows))]
        original_ids = {new.physical_id: old.physical_id for new, old in zip(renamed, reversed(starts + flows))}
        result = analyze(renamed, [])["prediction"]["ta_physical_ids"]["TA0002"]
        self.assertEqual([original_ids[pid] for pid in result], expected)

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
        result = analyze(events, [])
        self.assertEqual(result["prediction"]["physical_id_set"], [])
        self.assertEqual([c["physical_id"] for c in result["candidates"]], ["pr-seed"])

    def test_same_action_does_not_cause_unbounded_expansion(self):
        result = analyze([event("pr-seed"), network("pr-net-a"), network("pr-net-b")], [])
        self.assertEqual(result["selection"]["greedy_ids"], ["pr-net-a"])
        self.assertEqual(result["selection"]["rejected_ids"], ["pr-net-b"])

    def test_all_high_confidence_records_remain_even_when_action_is_covered(self):
        result = analyze([event("pr-seed-a"), event("pr-seed-b")], [])
        for candidate in result["candidates"]:
            candidate["score"] = 0.93
        selected = reselect(result)
        self.assertEqual(selected["selection"]["mandatory_ids"], ["pr-seed-a", "pr-seed-b"])
        self.assertEqual(len(selected["actions"]), 1)

    def test_real_engine_hit_owns_seed_and_preserves_evidence(self):
        result = analyze([event("pr-seed")], [{"physical_id": "pr-seed", "rule_id": "r1",
            "title": "Demo", "level": "high", "tactics": ["TA0002"]}])
        self.assertEqual(result["candidates"][0]["source"], "zircolite")
        self.assertEqual(result["candidates"][0]["evidence_ids"], ["pr-seed"])
        self.assertEqual(result["candidates"][0]["score"], 0.62)
        self.assertEqual(result["prediction"]["physical_id_set"], [])

    def test_ta_limit_and_deterministic_order(self):
        result = analyze([e for i in range(4) for e in (event(f"pr-{i}", key=f"process-{i}"),
                                                       network(f"net-{i}", key=f"process-{i}"))], [])
        self.assertEqual(result["prediction"]["ta_physical_ids"]["TA0002"],
                         ["pr-0", "pr-1", "pr-2"])
        self.assertEqual(len(result["prediction"]["physical_id_set"]), 8)

    def test_pid_reuse_and_an_observed_exit_end_correlation(self):
        seed = replace(event("pr-seed", key=None), raw={"Image": "powershell.exe", "ProcessId": "0x20"})
        later = replace(event("pr-new", key=None), timestamp="2026-12-01T00:00:05Z",
                        raw={"Image": "backup.exe", "ProcessId": 32})
        flow = replace(network(key=None), raw={"Image": "powershell.exe", "ProcessId": 32})
        self.assertEqual(EvidenceIndex([seed, flow]).owner(flow), seed)
        self.assertIsNone(EvidenceIndex([seed, later, flow]).owner(flow))
        strong = event("pr-strong")
        exit_event = replace(strong, physical_id="pr-exit", event_type="process_exit", timestamp="2026-12-01T00:00:05Z")
        self.assertIsNone(EvidenceIndex([strong, exit_event, network()]).owner(network()))

    def test_windows_file_links_require_same_host_and_actor(self):
        def record(pid, key, kind, when, *, host="station", **raw):
            return replace(event(pid, kind=kind, host=host, key=key, command=None,
                                 timestamp=f"2026-12-01T00:00:{when:02}Z"),
                           raw={"SourceType": "ecar", **raw})
        writer = record("writer", "writer-guid", "process", 1,
                        Image="C:/Windows/System32/cmd.exe", ParentImage="C:/Windows/System32/svchost.exe")
        reader = record("reader", "reader-guid", "process", 5,
                        Image="C:/Windows/System32/service.exe")
        artifact = "C:/Windows/custom/example.dll"
        write = record("write", None, "file", 3, actorID="writer-guid", object="FILE", action="CREATE", FilePath=artifact)
        load = record("load", None, "module", 6, actorID="reader-guid", object="MODULE", action="LOAD", FilePath=artifact)
        result = analyze([writer, reader, write, load], [])
        self.assertEqual(set(result["prediction"]["physical_id_set"]), {"writer", "reader", "write", "load"})
        other_host = replace(load, hostname="other")
        self.assertEqual(analyze([writer, reader, write, other_host], [])["prediction"]["physical_id_set"], [])

    def test_sideload_tactic_requires_corroboration_and_non_system_module_location(self):
        def predictions(directory, dll, corroborated):
            folder = "C:/" + directory + "/"
            writer = replace(event("writer", key="writer", command=None), raw={
                "Image": "C:/Windows/System32/cmd.exe", "ParentImage": "C:/Windows/System32/services.exe"})
            reader = replace(event("reader", key="reader", command=None), raw={"Image": folder + "app.exe"})
            write = replace(event("write", key=None, kind="file", timestamp="2026-12-01T00:00:01Z"),
                            raw={"SourceType": "ecar", "actorID": "writer", "object": "FILE", "action": "CREATE", "FilePath": folder + dll})
            load = replace(event("load", key=None, kind="module", timestamp="2026-12-01T00:00:02Z"),
                           raw={"SourceType": "ecar", "actorID": "reader", "object": "MODULE", "action": "LOAD",
                                "FilePath": folder + dll, "Image": folder + "app.exe"})
            records = [reader, load] + ([writer, write] if corroborated else [])
            return analyze(records, [])["prediction"]["ta_physical_ids"].get("TA0005", [])

        self.assertEqual(predictions("apps", "version.dll", True), ["load"])
        self.assertEqual(predictions("apps", "version.dll", False), [])
        self.assertEqual(predictions("Windows/System32", "version.dll", True), [])
        self.assertEqual(predictions("apps", "app-private.dll", True), [])

    def test_review_prioritizes_untagged_cross_source_evidence(self):
        ids = [f"selected-{i}" for i in range(6)]
        trial_ids = [*ids, "untagged", "mandatory", "below-threshold", "same", "cross"]
        events = [replace(event(pid), raw={"SourceType": "zeek" if pid == "cross" else "sysmon"}) for pid in trial_ids]
        candidates = [
            {"physical_id": pid, "candidate_id": pid, "selected": pid in ids, "score": score,
             "tactics": ["TA0002"] if pid == ids[0] else [], "evidence_ids": [pid, *links],
             "action_id": pid, "reasons": []}
            for pid, score, links in [
                (ids[0], 0.89, ["cross"]),
                *((pid, 0.85, ["same"]) for pid in ids[1:]),
                ("untagged", 0.76, ["same", "cross"]),
                ("mandatory", 0.90, ["cross"]),
                ("below-threshold", 0.74, ["cross"]),
            ]
        ]
        analysis = {"candidates": candidates, "selection": {"thresholds": {"minimum_evidence": 0.75}}}
        batch = review_candidates(events, analysis)
        self.assertEqual([c["physical_id"] for c in batch], ["below-threshold", "untagged", *ids[:4]])
        self.assertTrue(batch[0]["below_threshold"])
        self.assertEqual(batch[1]["evidence_ids"], ["untagged", "cross"])
        self.assertIn("source=zeek", batch[1]["context"]["summary"])
        self.assertEqual(batch[3]["evidence_ids"], [ids[1], "same"])

    def test_supported_below_threshold_candidate_can_fill_missing_action(self):
        record = event("weak")
        hit = {"physical_id": "weak", "rule_id": "fixture", "title": "Fixture rule", "tactics": []}
        analysis = analyze([record], [hit])
        self.assertEqual(analysis["prediction"]["physical_id_set"], [])
        self.assertTrue(review_candidates([record], analysis)[0]["below_threshold"])
        review = {"candidate_id": "weak", "decision": "support", "tactics": ["TA0002"],
                  "evidence_ids": ["weak"], "reason": "CommandLine shows encoded PowerShell execution"}
        result = apply_reviews(analysis, [review])
        self.assertEqual(result["prediction"]["physical_id_set"], ["weak"])
        self.assertEqual(result["selection"]["mandatory_ids"], [])
        self.assertEqual(apply_reviews(analysis, [{**review, "tactics": []}])["prediction"], analysis["prediction"])

    def test_uncertain_review_keeps_prediction(self):
        original = analyze([event("pr-seed"), network()], [])
        reviews = [{"candidate_id": "pr-net", "decision": "uncertain", "tactics": [], "evidence_ids": []}]
        self.assertEqual(apply_reviews(original, reviews)["prediction"], original["prediction"])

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

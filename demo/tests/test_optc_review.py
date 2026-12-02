import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from submission_agent.agent.explore import exploration_candidates
from submission_agent.agent.review import apply_reviews, review_candidates, review_scene
from submission_agent.data_pipeline import event_review_summary, load_scenario
from submission_agent.detection import analyze


def ecar(event_id, host, obj, action, object_id, actor_id, seconds=0, **properties):
    return {
        "id": event_id, "hostname": host, "object": obj, "action": action, "properties": properties,
        "objectID": object_id, "actorID": actor_id, "timestamp_ms": 1_500_000_000_000 + seconds * 1000,
    }


def load_events(records):
    with TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "data").mkdir()
        (root / "data/ecar.json").write_text("".join(json.dumps(record) + "\n" for record in records))
        index = {record["id"]: {"filepath": "data/ecar.json", "linenumber": line}
                 for line, record in enumerate(records, 1)}
        (root / "Label_Index.json").write_text(json.dumps(index))
        return load_scenario(root)


class OpTCReviewTests(unittest.TestCase):
    def test_cross_host_service_job_needs_corroboration_to_be_promoted(self):
        records = [ecar(f"pr-{i}", f"desktop-{i}", "PROCESS", "CREATE", f"instance-{i}", "parent",
                        image_path="cmd.exe", parent_image_path="svchost.exe",
                        command_line=r'cmd.exe /c "C:\jobs\inventory.cmd"') for i in range(3)]
        events = load_events(records)
        hits = [dict(physical_id=record["id"], rule_id="78567729-ccc2-4cbb-9f67-04b4c0983c05",
                     title="Service host launches interpreter", tactics=[]) for record in records]
        analysis = analyze(events, hits)
        self.assertIn("3 台主机共出现 3 次", review_candidates(events, analysis)[0]["reasons"][-1])
        decision = {"candidate_id": "pr-0", "decision": "support", "tactics": ["TA0002"],
                    "reason": "command launches batch file", "evidence_ids": ["pr-0"]}
        blocked = apply_reviews(analysis, [decision])
        self.assertEqual(blocked["prediction"]["physical_id_set"], [])
        self.assertEqual(blocked["candidates"][0]["review_promotion_block"],
                         "repeated_service_job_without_corroboration")
        self.assertEqual(apply_reviews(analyze(events[:2], hits[:2]), [decision])["prediction"]["physical_id_set"],
                         ["pr-0"])

    def test_optc_shell_and_registry_are_visible_and_linked_to_the_right_instance(self):
        events = load_events([
            ecar("pr-start", "endpoint", "PROCESS", "CREATE", "actor", "parent",
                 image_path="powershell.exe", command_line="powershell.exe -enc ZGVtbw=="),
            ecar("pr-shell", "endpoint", "SHELL", "COMMAND", "event", "actor", 1,
                 payload="Get-Date", context_info="observed"),
            ecar("pr-registry", "endpoint", "REGISTRY", "ADD", "event", "actor", 2,
                 key=r"HKCU\Software\Example", value="Example", data="data"),
            ecar("pr-other", "other-endpoint", "SHELL", "COMMAND", "event", "actor", 1, payload="Get-Date"),
        ])
        analysis = analyze(events, [])
        candidates = {c["physical_id"]: c for c in analysis["candidates"]}
        self.assertEqual(set(candidates), {"pr-start", "pr-shell", "pr-registry"})
        self.assertIn("pr-start", candidates["pr-shell"]["evidence_ids"])
        self.assertIn("pr-start", candidates["pr-registry"]["evidence_ids"])
        self.assertIn("CommandLine=Get-Date", event_review_summary(events[1]))
        self.assertIn("RegistryValue=Example", event_review_summary(events[2]))
        self.assertIn("RegistryKey=HKCU", event_review_summary(events[2]))
        exploration = {c["physical_id"]: c for c in exploration_candidates(events, {"pr-start"})}
        self.assertEqual(exploration["pr-registry"]["evidence_ids"], ["pr-registry", "pr-start"])
        self.assertEqual(exploration["pr-other"]["evidence_ids"], ["pr-other"])

    def test_exploration_records_why_a_support_did_not_enter_prediction(self):
        events = load_events([ecar("pr-activity", "endpoint", "REGISTRY", "ADD", "event", "actor",
                                   key=r"HKCU\Software\Example", value="Example")])
        analysis = analyze(events, [])
        reviewer = Mock(disabled_reason=None)
        reviewer.can_review_extra.return_value = True
        reviewer.review.return_value = [{
            "candidate_id": "pr-activity", "decision": "support", "tactics": ["TA0003"],
            "reason": "mentions a key without quoting any field", "evidence_ids": ["pr-activity"],
        }], {"status": "ok"}
        reviews, batches = review_scene(events, analysis, reviewer, "live", rule_hits=0)
        self.assertEqual(reviews, [])
        self.assertEqual(batches[0]["exploration_outcomes"], {"missing_quoted_field": 1})

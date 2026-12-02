import unittest
from dataclasses import replace
from unittest.mock import Mock

from submission_agent.agent.review import apply_reviews, review_scene
from submission_agent.agent.explore import exploration_candidates
from submission_agent.domain import Event


def candidates(count, *, strong=False):
    events, findings = [], []
    for i in range(count):
        pid = f"pr-{i:02}"
        novel = i < 4 or i >= 10 or strong
        machine = f"host-{i}" if novel else "host-0"
        source = ("ecar", "sysmon", "zeek", "web")[i % 4] if novel else "ecar"
        process = f"process-{i}" if novel else "process-0"
        selected = strong or i >= 10
        events.append(Event(pid, f"data/{machine}/log", i + 1, None, machine, process,
                            None, "other", None, None, {"SourceType": source}))
        findings.append({
            "candidate_id": pid, "physical_id": pid, "action_id": process,
            "evidence_ids": [pid], "reasons": ["record has a detection signal"], "tactics": [],
            "score": 0.80 if selected else 0.65, "selected": selected, "cross_source": strong,
        })
    analysis = {"candidates": findings,
                "selection": {"thresholds": {"minimum_evidence": 0.75}, "coverage": True}}
    return events, analysis


class ReviewBatchTests(unittest.TestCase):
    def test_bare_sysmon_shell_links_the_observed_parent_start(self):
        def launch(pid, when, image, command, parent=None, host="host"):
            return Event(pid, "events.json", 1, f"2024-01-01T00:00:{when}Z", host, f"{host}:{pid}",
                         parent, "process", command, None, {"SourceType": "sysmon", "Image": image})

        parent = launch("pr-parent", "01", "payload.exe", "payload.exe /build")
        shell = launch("pr-shell", "02", "powershell.exe", "powershell", "host:pr-parent")
        candidate = next(c for c in exploration_candidates([parent, shell], set())
                         if c["physical_id"] == shell.physical_id)
        self.assertTrue(candidate["needs_context"])
        self.assertEqual(candidate["evidence_ids"], ["pr-shell", "pr-parent"])

    def test_sparse_scene_uses_two_disjoint_batches_and_checks_existing_predictions(self):
        events, analysis = candidates(18)
        reviewer = Mock(disabled_reason=None)
        reviewer.can_review_extra.return_value = True

        def respond(batch, mode, **kwargs):
            return [{"candidate_id": c["candidate_id"], "decision": "exclude",
                     "evidence_ids": [c["physical_id"]], "tactics": [], "reason": "routine test signal"}
                    for c in batch], {"status": "ok"}

        reviewer.review.side_effect = respond
        reviews, reports = review_scene(events, analysis, reviewer, "live", rule_hits=0, remaining_scenes=2)
        first, second = [call.args[0] for call in reviewer.review.call_args_list]
        self.assertEqual([report["candidate_count"] for report in reports], [4, 4])
        self.assertEqual([c["physical_id"] for c in first[:2]], [f"pr-{i:02}" for i in range(2)])
        self.assertTrue(all(c.get("below_threshold") for c in first[:2]))
        self.assertTrue({c["physical_id"] for c in second}.isdisjoint(
            pid for c in first for pid in c["evidence_ids"]))
        reviewer.can_review_extra.assert_called_once_with(2)
        self.assertLess(len(apply_reviews(analysis, reviews)["prediction"]["physical_id_set"]), 8)

    def test_supported_scene_uses_one_short_batch(self):
        events, analysis = candidates(10, strong=True)
        reviewer = Mock(disabled_reason=None)
        reviewer.review.return_value = [], {"status": "ok"}
        _, reports = review_scene(events, analysis, reviewer, "live", rule_hits=25)
        self.assertEqual([report["candidate_count"] for report in reports], [3])
        reviewer.can_review_extra.assert_not_called()

    def test_uncovered_action_leads_the_first_batch_with_linked_evidence(self):
        events, analysis = candidates(18)
        analysis["selection"]["covered_action_ids"] = ["process-0", "process-1", "process-2"]
        findings = analysis["candidates"]
        findings[3].update(source="windows_launch_connection", evidence_ids=["pr-03", "pr-16", "pr-17"])
        findings[17]["action_id"] = findings[3]["action_id"]
        reviewer = Mock(disabled_reason=None)
        reviewer.can_review_extra.return_value = True
        reviewer.review.return_value = [], {"status": "ok"}
        review_scene(events, analysis, reviewer, "live", rule_hits=25)
        first, second = [call.args[0] for call in reviewer.review.call_args_list]
        self.assertEqual(first[0]["physical_id"], "pr-03")
        self.assertEqual(first[0]["context"]["physical_id"], "pr-16")
        self.assertEqual(first[0]["related"]["physical_id"], "pr-17")
        self.assertTrue({pid for c in first for pid in c["evidence_ids"]}.isdisjoint(
            pid for c in second for pid in c["evidence_ids"]))

    def test_many_hits_for_one_action_still_use_exploration(self):
        events, analysis = candidates(14, strong=True)
        for candidate in analysis["candidates"]:
            candidate["action_id"] = "one-action"
        reviewer = Mock(disabled_reason=None)
        reviewer.can_review_extra.return_value = True
        reviewer.review.return_value = [], {"status": "ok"}
        _, reports = review_scene(events, analysis, reviewer, "live", rule_hits=100)
        self.assertEqual([report["candidate_count"] for report in reports], [4, 4])

    def test_missing_endpoint_source_prevents_short_review_even_with_many_hits(self):
        events, analysis = candidates(10, strong=True)
        events = [replace(e, raw={"SourceType": "sysmon"}) for e in events]
        reviewer = Mock(disabled_reason=None)
        reviewer.can_review_extra.return_value = True
        reviewer.review.return_value = [], {"status": "ok"}
        _, reports = review_scene(events, analysis, reviewer, "live", rule_hits=25)
        self.assertEqual([report["candidate_count"] for report in reports], [4, 4])

    def test_extra_batch_yields_to_reserved_budget(self):
        events, analysis = candidates(18)
        reviewer = Mock(disabled_reason=None)
        reviewer.review.return_value = [], {"status": "ok"}
        reviewer.can_review_extra.return_value = False
        _, reports = review_scene(events, analysis, reviewer, "live", rule_hits=1, remaining_scenes=20)
        self.assertEqual([report["candidate_count"] for report in reports], [4])

    def test_invalid_first_batch_leaves_room_for_fresh_second_batch(self):
        events, analysis = candidates(18)
        reviewer = Mock(disabled_reason=None)
        reviewer.can_review_extra.return_value = True
        reviewer.review.side_effect = [
            ([], {"status": "failed", "invalid_result": True, "finish_reason": "length", "attempted_models": ["glm"]}),
            ([], {"status": "ok", "attempted_models": ["glm"]}),
        ]
        _, reports = review_scene(events, analysis, reviewer, "live", rule_hits=1)
        first, second = reviewer.review.call_args_list
        self.assertFalse(first.kwargs["retry_invalid"])
        self.assertEqual(second.kwargs["max_attempts"], 1)
        self.assertEqual(len(second.args[0]), 2)
        self.assertEqual([report["status"] for report in reports], ["failed", "ok"])
        self.assertTrue({c["physical_id"] for c in second.args[0]}.isdisjoint(
            pid for c in first.args[0] for pid in c["evidence_ids"]))

    def test_empty_pool_recovers_only_original_log_with_cited_field(self):
        events = [
            Event(f"pr-{i}", f"data/host{i}/events.json", 1, "2024-01-01T00:00:00Z",
                  f"host{i}", None, None, "process", "test-command", None,
                  {"SourceType": "ecar", "CommandLine": "test-command"})
            for i in range(2)
        ]
        analysis = {"candidates": [], "actions": [],
                    "selection": {"thresholds": {"minimum_evidence": 0.75}, "coverage": True}}
        reviewer = Mock(disabled_reason=None)
        reviewer.can_review_extra.return_value = True

        def respond(batch, mode, **kwargs):
            self.assertTrue(all(c["exploration"] and c["below_threshold"] for c in batch))
            return [
                {"candidate_id": c["candidate_id"], "decision": "support", "tactics": ["TA0002"],
                 "evidence_ids": [c["physical_id"]],
                 "reason": "Observed CommandLine=test-command" if c["physical_id"] == "pr-0" else "No field cited"}
                for c in batch
            ], {"status": "ok", "attempted_models": ["primary"]}

        reviewer.review.side_effect = respond
        reviews, reports = review_scene(events, analysis, reviewer, "live", rule_hits=0)
        self.assertEqual(reports[0]["exploration_count"], 2)
        self.assertEqual(apply_reviews(analysis, reviews)["prediction"]["physical_id_set"], ["pr-0"])

    def test_fallback_consumes_the_second_request(self):
        events, analysis = candidates(18)
        reviewer = Mock(disabled_reason=None)
        reviewer.review.return_value = [], {"status": "ok", "attempted_models": ["primary", "backup"]}
        _, reports = review_scene(events, analysis, reviewer, "live", rule_hits=0)
        self.assertEqual(len(reports), 1)
        reviewer.review.assert_called_once()

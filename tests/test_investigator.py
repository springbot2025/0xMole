"""Regressions for the bounded local investigation and scene budget."""

from concurrent.futures import ThreadPoolExecutor
import json
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from oxmole.detection import Observation, Timeline, predict
from oxmole.investigation_tools import InvestigationTools
from oxmole.investigator import EvidenceReview, _merge, investigate
from oxmole.model_client import Endpoint, Model, ModelClient


def observe(ident, kind, offset, target, signals=None, host="lab"):
    return Observation(ident, 1700000000 + offset, "windows", host, kind,
                       ("identity-helper", target), (("guid", host, "guid-lab"),),
                       (), signals or [], score=60 if signals else 0)


class InvestigatorTests(unittest.TestCase):
    def test_truncated_first_screen_recovers_without_spending_a_second_reasoning_budget(self):
        client = ModelClient(Endpoint("judge.test", None, "/v1/chat/completions", True, False),
                             Model("deepseek-v4.1-flash", 20, 80, "none"), "fixture-key", 5_000_000)
        trunc = {"choices": [{"finish_reason": "length"}]}
        complete = {"choices": [{"finish_reason": "stop", "message": {"content": '{"queries":[]}'}}]}
        with patch.object(client, "_request", side_effect=[trunc, complete]):
            response = client.review("Return JSON.", '{"phase":"screen"}', deadline=monotonic()+16,
                                     effort="low", max_output_tokens=3072)
        self.assertEqual(response, {"queries":[]})
        stats = client.diagnostics()
        self.assertEqual(stats["fast_valid_responses"], 1)
        self.assertEqual(stats["first_pass_attempted"], 2)
        self.assertEqual(stats["deep_attempted"], 0)

    def test_single_anchor_can_request_a_timeline_but_cannot_cite_itself(self):
        root = observe("lead", "process", 0, "operator action", [("TA0002", 62, "local-lead")])
        neighbor = observe("note", "file", 4, "routine activity")
        root.keys = neighbor.keys = ()
        seen = []
        def review(_prompt, user, **_):
            frame = json.loads(user)
            seen.append((frame["phase"], len(frame["events"])))
            return {"findings": [{"id": "e1", "tactic": "TA0002", "confidence": "high", "support": ["e1"]}],
                    "queries": [{"tool": "timeline", "anchor": "e1", "seconds": 10, "limit": 4}]}
        client = Mock()
        client.review.side_effect = review
        baseline = {"physical_id_set": [], "ta_physical_ids": {}}
        with ThreadPoolExecutor(max_workers=2) as executor:
            result, stats = investigate([root, neighbor], baseline, client, monotonic()+12, executor, False, Mock())
        self.assertIn(("screen", 1), seen)
        self.assertGreater(stats["tool_matches"], 0)
        self.assertGreater(stats["single_record_screens"], 0)
        self.assertEqual(result, baseline)

    def test_same_short_host_in_different_domains_cannot_supply_evidence(self):
        root = observe("first", "process", 0, "artifact.txt")
        same_domain = observe("same-domain", "file", 1, "artifact.txt")
        other_domain = observe("other-domain", "file", 1, "artifact.txt")
        unqualified = observe("unqualified", "file", 1, "artifact.txt")
        root.host_identity = same_domain.host_identity = "lab.example"
        other_domain.host_identity = "lab.other"
        review = EvidenceReview([root, same_domain, other_domain, unqualified], {
            "physical_id_set": [], "ta_physical_ids": {},
        })
        self.assertEqual(set(review.neighbors(0)), {1})
        request = {"tool": "literal", "anchor": "e1", "text": "artifact.txt"}
        self.assertEqual(review.tools.query(request, {"e1": 0}, deadline=monotonic() + 1), [1])

    def test_trace_returns_exact_path_without_late_or_other_host_writes(self):
        target = "c:/users/example/tool.exe"
        artifact = ("artifact", "lab", target)
        guid = ("guid", "lab", "recorded-guid")
        socket = ("flow", "192.0.2.2", "52000", "192.0.2.3", "443")
        staged = observe("staged", "file", 0, target)
        staged.keys, staged.operation = (artifact,), "file-create"
        launched = observe("launch", "process", 1, "activity")
        launched.activity, launched.keys = (target, "activity"), (artifact, guid)
        flowed = observe("flow", "flow", 2, "endpoint socket")
        flowed.keys = (guid, socket)
        captured = observe("capture", "conn", 3, "network capture", host="")
        captured.source, captured.keys = "zeek", (socket,)
        late = observe("late", "file", 4, target)
        late.keys, late.operation = (artifact,), "file-create"
        elsewhere = observe("elsewhere", "file", 0, target, host="other")
        elsewhere.keys, elsewhere.operation = (("artifact", "other", target),), "file-create"
        review = EvidenceReview([staged, launched, flowed, captured, late, elsewhere], {
            "physical_id_set": [], "ta_physical_ids": {},
        })
        request = {"tool": "trace", "anchor": "e1", "limit": 8}
        self.assertEqual(review.tools.query(request, {"e1": 0}, deadline=monotonic() + 1), [1, 2, 3])
        self.assertEqual(review.tools.query(request, {}, deadline=monotonic() + 1), [])
        self.assertEqual(review.tools.query(request, {"e1": 0}, deadline=0), [])

    def test_final_review_keeps_a_screened_lane_without_a_tool_reply(self):
        rows = []
        for host in ("one", "two", "three"):
            rows.append(observe(host, "process", 0, host, host=host))
            rows.extend(observe(f"{host}-{i}", "file", i, f"effect-{i}", host=host)
                        for i in range(1, 7))
        baseline = {"physical_id_set": [], "ta_physical_ids": {}}
        client = Mock()
        final_hosts = set()

        def answer(_prompt, user, **_):
            frame = json.loads(user)
            record = frame["events"][0]
            if frame["phase"] == "screen" and record["host"] != "three":
                return {"queries": [{"tool": "timeline", "anchor": record["id"], "limit": 3}]}
            if frame["phase"] == "final":
                final_hosts.add(record["host"])
            return {}

        client.review.side_effect = answer
        with patch("oxmole.investigator._anchor_groups", return_value=[[0], [7], [14]]):
            with ThreadPoolExecutor(max_workers=1) as executor:
                investigate(rows, baseline, client, monotonic() + 10, executor, False, Mock())
        self.assertIn("three", final_hosts)

    def test_deliberate_truncation_can_retry_once_without_thinking(self):
        client = ModelClient(Endpoint("judge.test", None, "/v1/chat/completions", True, False),
                             Model("deepseek-v4.1-flash", 20, 80, "none"), "fixture-key", 5_000_000)
        truncated = {"choices": [{"finish_reason": "length"}]}
        complete = {"choices": [{"finish_reason": "stop", "message": {"content": '{"findings":[]}'}}]}
        with patch.object(client, "_request", side_effect=[truncated, complete]) as send:
            result = client.review("Return JSON.", '{"phase":"final"}', deadline=monotonic() + 12,
                                   effort="medium", deliberate=True, allowance=client.scene_allowance(1))
        self.assertEqual(result, {"findings": []})
        self.assertEqual([json.loads(call.args[0])["reasoning_effort"] for call in send.call_args_list],
                         ["medium", "none"])
        self.assertEqual(client.diagnostics()["truncation_retries"], 1)

    def test_retry_episode_enters_screen_without_becoming_verifier_support(self):
        retry = observe("retry", "conn", 1, "no response")
        established = observe("success", "conn", 5, "established")
        other_sensor = observe("other-sensor", "conn", 6, "established elsewhere")
        retry.keys = (("zeek", "sensor", "first"),)
        established.keys = (("zeek", "sensor", "second"),)
        other_sensor.keys = (("zeek", "other", "second"),)
        retry.review_group = established.review_group = ("connection-retry", "sensor", "peer")
        retry.review_signals.append(("", 61, "external-reconnection"))
        retry.review_role = "retry"
        established.review_role = "established"
        local = {"physical_id_set": [], "ta_physical_ids": {}}
        review = EvidenceReview([retry, established, other_sensor], local)
        lane = review.start(review.cold_groups(1)[0])
        payload, evidence = review.frame(lane, "screen")
        self.assertEqual({event["id"] for event in json.loads(payload)["events"]}, {"e1", "e2"})
        self.assertTrue(all(not links for _, links in evidence.values()))

    def test_cold_process_cannot_use_routine_system_library_as_support(self):
        start = observe("start", "process", 0, "local inventory")
        library = observe("library", "module", 1, "c:\\windows\\system32\\kernel32.dll")
        changed = observe("new", "file", 2, "c:\\users\\public\\result.zip")
        start.review_signals.append(("", 59, "unusual-executable"))
        review = EvidenceReview([start, library, changed], {
            "physical_id_set": [], "ta_physical_ids": {},
        })
        _, evidence = review.frame(review.start([0]), "screen")
        self.assertEqual(evidence["e1"][1], {"e3"})

    def test_corroborated_record_does_not_start_an_unrelated_graph_expansion(self):
        root = observe("matched-result", "process", 0, "task action result")
        root.corroborated_signals.append(("TA0008", 90, "test-corroboration"))
        other = observe("unrelated-file", "file", 1, "unrelated.txt")
        self.assertEqual(predict([root, other]), {
            "physical_id_set": ["matched-result"], "ta_physical_ids": {"TA0008": ["matched-result"]},
        })

    def test_known_record_needs_a_matching_local_signal_for_a_new_tactic(self):
        known = observe("known-file", "file", 0, "account material")
        found = observe("new-record", "process", 2, "related action")
        baseline = {"physical_id_set": ["known-file"], "ta_physical_ids": {"TA0006": ["known-file"]}}
        proposal = [(0, "TA0002"), (1, "TA0003")]
        self.assertEqual(_merge([known, found], baseline, proposal), {
            "physical_id_set": ["known-file", "new-record"],
            "ta_physical_ids": {"TA0006": ["known-file"], "TA0003": ["new-record"]},
        })
        known.signals.append(("TA0002", 68, "local-execution-evidence"))
        self.assertEqual(_merge([known, found], baseline, proposal)["ta_physical_ids"]["TA0002"],
                         ["known-file"])

    def test_scoped_literal_uses_observed_text_and_never_crosses_host(self):
        rows = [
            observe("root", "process", 0, "opens artifact.txt"),
            observe("related", "file", 10, "artifact.txt"),
            observe("other-host", "file", 5, "artifact.txt", host="other"),
            observe("out-of-window", "file", 200, "artifact.txt"),
        ]
        tool = InvestigationTools(rows, Timeline(rows))
        query = {"tool": "literal", "anchor": "e1", "text": "artifact.txt", "seconds": 20}
        stop = monotonic() + 10
        self.assertEqual(tool.query(query, {"e1": 0}, deadline=stop), [1])
        self.assertEqual(tool.query({**query, "text": "unobserved.txt"}, {"e1": 0}, deadline=stop), [])
        self.assertEqual(tool.query({**query, "tool": "shell"}, {"e1": 0}, deadline=stop), [])
        self.assertEqual(tool.query({**query, "path": "/data"}, {"e1": 0}, deadline=stop), [])

    def test_multiple_rounds_fetch_new_evidence_before_medium_review(self):
        rows = [observe("root", "process", 0, "activity", [("TA0002", 62, "test-signal")])]
        rows.extend(observe(f"detail-{n}", "file", n, f"artifact-{n}.txt") for n in range(1, 30))
        local = {"physical_id_set": [], "ta_physical_ids": {}}
        client = Mock()
        phases = []

        def answer(_prompt, user, *, effort, **_):
            packet = json.loads(user)
            phase = packet["phase"]
            phases.append((phase, effort, {row["id"] for row in packet["events"]}))
            if phase == "screen":
                return {"queries": [{"tool": "timeline", "anchor": "e1", "limit": 4}]}
            if phase == "investigate":
                return {"queries": [{"tool": "neighbors", "anchor": "e1", "limit": 4},
                                    {"tool": "timeline", "anchor": "e1", "limit": 5}]}
            new = sorted(set(row["id"] for row in packet["events"]
                             if "e1" in row["links"]) - phases[0][2])
            return {"findings": [{"id": new[0], "tactic": "TA0003", "confidence": "high",
                                  "support": ["e1"]},
                                 {"id": "e999", "tactic": "TA0003", "confidence": "high",
                                  "support": ["e1"]}]}

        client.review.side_effect = answer
        with ThreadPoolExecutor(max_workers=4) as executor:
            prediction, stats = investigate(rows, local, client, monotonic() + 10,
                                            executor, False, Mock())
        self.assertEqual([(phase, effort) for phase, effort, _ in phases],
                         [("screen", "low"), ("investigate", "low"), ("final", "medium")])
        self.assertEqual(stats["followup_batches"], 2)
        self.assertEqual(len(prediction["physical_id_set"]), 1)
        self.assertTrue(prediction["physical_id_set"][0].startswith("detail-"))
        self.assertEqual(prediction["ta_physical_ids"]["TA0003"], prediction["physical_id_set"])

    def test_medium_review_can_resolve_linked_evidence_without_a_new_tool_hit(self):
        rows = [
            observe("process", "process", 0, "stages a file", [("TA0009", 62, "test-signal")]),
            observe("result", "file", 1, "report.zip"),
        ]
        local = {"physical_id_set": [], "ta_physical_ids": {}}
        client = Mock()
        attempts = []

        def answer(_prompt, user, *, effort, **_):
            attempts.append((json.loads(user)["phase"], effort))
            if effort == "low":
                return {"queries": [{"tool": "literal", "anchor": "e1", "text": "unseen"}]}
            return {"findings": [{"id": "e2", "tactic": "TA0009", "confidence": "high",
                                  "support": ["e1"]}]}

        client.review.side_effect = answer
        with ThreadPoolExecutor(max_workers=2) as executor:
            prediction, stats = investigate(rows, local, client, monotonic() + 10,
                                            executor, True, Mock())
        self.assertEqual(attempts, [("screen", "low"), ("final", "medium")])
        self.assertEqual(stats["tool_matches"], 0)
        self.assertEqual(prediction["physical_id_set"], ["result"])

    def test_scene_allowance_does_not_consume_other_scenes(self):
        client = ModelClient(Endpoint("judge.test", None, "/v1/chat/completions", True, False),
                             Model("test", 20, 80, "low"), "fixture-key", 1000)
        first, second = client.scene_allowance(2), client.scene_allowance(2)
        self.assertTrue(client._reserve(500, first))
        self.assertFalse(client._reserve(1, first))
        self.assertTrue(client._reserve(500, second))
        self.assertFalse(client._reserve(1, second))


if __name__ == "__main__":
    unittest.main()

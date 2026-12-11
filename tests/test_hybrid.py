"""Regression tests for bounded model review using synthetic observations."""

from copy import deepcopy
from io import BytesIO
import json
import os
from time import monotonic
import unittest
from unittest.mock import MagicMock, Mock, patch

from oxmole.detection import Observation
from oxmole.hybrid import MAX_PACKETS, PACKET_SIZE, review_prediction
from oxmole.model_client import Endpoint, Model, ModelClient


class HybridReviewTests(unittest.TestCase):
    def setUp(self):
        self.rows = [
            self.observation("pr-baseline-anchor", "process", "lineage-a", 88),
            self.observation("pr-candidate-file", "file", "lineage-a", 61),
            self.observation("pr-unrelated-anchor", "process", "lineage-b", 83),
            self.observation("pr-unrelated-module", "module", "lineage-b", 58),
            self.observation("pr-unlinked-registry", "registry", "lineage-c", 57),
        ]
        self.baseline = {
            "ta_physical_ids": {"TA0002": ["pr-baseline-anchor", "pr-unrelated-anchor"]},
            "physical_id_set": ["pr-baseline-anchor", "pr-unrelated-anchor"],
        }

    @staticmethod
    def observation(ident, kind, lineage, score, detail=""):
        return Observation(
            ident=ident,
            timestamp=1700000000.0,
            source="windows",
            host="test-endpoint",
            kind=kind,
            activity=(r"c:\example\observed.exe", f"synthetic {kind} activity {detail}"),
            keys=(("guid", "test-endpoint", lineage),),
            parents=(),
            signals=[("TA0003", score, f"observed-test-{kind}")],
            score=score,
        )

    @staticmethod
    def candidate(request, kind):
        return next((event for event in request["events"] if event["kind"] == kind), None)

    def apply(self, responder, deadline=None):
        stop = monotonic() + 10 if deadline is None else deadline
        client = Mock()
        exchanges = []

        def review(system, user, *, deadline, deliberate=False):
            request = json.loads(user)
            exchanges.append((system, user, deadline, request))
            return responder(request)

        client.review.side_effect = review
        result = review_prediction(self.rows, self.baseline, client, stop)
        for system, user, deadline, request in exchanges:
            self.assertIsInstance(system, str)
            self.assertEqual(deadline, stop)
            ids = {event["id"] for event in request["events"]}
            self.assertLessEqual(len(ids), PACKET_SIZE)
            for event in request["events"]:
                self.assertRegex(event["id"], r"^e\d+$")
                self.assertLessEqual(set(event["links"]), ids)
            self.assertFalse(any(row.ident in user for row in self.rows))
        return result, [request for _, _, _, request in exchanges], client

    def assert_only_initial(self, requests):
        self.assertGreater(len(requests), 0)
        self.assertLessEqual(len(requests), MAX_PACKETS)
        self.assertTrue(all(request["phase"] == "initial" for request in requests))

    def test_high_confidence_linked_finding_adds_existing_id(self):
        original = deepcopy(self.baseline)

        def response(request):
            candidate = self.candidate(request, "file")
            if not candidate:
                return {}
            return {"findings": [{
                "id": candidate["id"], "tactic": "TA0003", "confidence": "high",
                "support": [candidate["links"][0]],
            }], "expand": []}

        result, requests, _ = self.apply(response)
        self.assert_only_initial(requests)
        self.assertEqual(result["physical_id_set"], original["physical_id_set"] + ["pr-candidate-file"])
        self.assertEqual(result["ta_physical_ids"]["TA0002"], original["ta_physical_ids"]["TA0002"])
        self.assertEqual(result["ta_physical_ids"]["TA0003"], ["pr-candidate-file"])
        self.assertEqual(self.baseline, original)

    def test_rejects_unlinked_unknown_or_low_confidence_findings(self):
        exercised_unlinked = []

        def response(request):
            candidate = self.candidate(request, "file")
            unlinked = self.candidate(request, "registry")
            if not candidate:
                return {}
            finding = {"id": candidate["id"], "tactic": "TA0003", "confidence": "high",
                       "support": [candidate["links"][0]]}
            findings = [
                {**finding, "id": "e99999"},
                {**finding, "support": ["e99999"]},
                {**finding, "support": [candidate["id"]]},
                {**finding, "confidence": "medium"},
                {**finding, "tactic": "TA9999"},
            ]
            if unlinked:
                exercised_unlinked.append((unlinked["id"], candidate["links"]))
                findings.append({**finding, "support": [unlinked["id"]]})
            return {"findings": findings, "expand": ["e99999"]}

        result, requests, _ = self.apply(response)
        self.assertTrue(exercised_unlinked)
        for ident, links in exercised_unlinked:
            self.assertNotIn(ident, links)
        self.assertEqual(result, self.baseline)
        self.assert_only_initial(requests)

    def test_can_add_tactic_without_adding_support_to_physical_ids(self):
        def response(request):
            candidate = self.candidate(request, "file")
            if not candidate:
                return {}
            linked = next(event for event in request["events"] if event["id"] in candidate["links"])
            return {"findings": [{
                "id": linked["id"], "tactic": "TA0003", "confidence": "high",
                "support": [candidate["id"]],
            }], "expand": []}

        result, _, _ = self.apply(response)
        self.assertEqual(result["physical_id_set"], self.baseline["physical_id_set"])
        self.assertEqual(result["ta_physical_ids"]["TA0003"], ["pr-baseline-anchor"])

    def test_malformed_or_failed_review_preserves_baseline(self):
        malformed = (None, {"findings": "not an array"}, {"findings": [None]})
        original = deepcopy(self.baseline)
        for response in malformed:
            with self.subTest(response=response):
                result, requests, _ = self.apply(lambda request: response)
                self.assertEqual(result, original)
                self.assert_only_initial(requests)

        def unavailable(_request):
            raise TimeoutError("simulated timeout")

        result, requests, _ = self.apply(unavailable)
        self.assertEqual(result, original)
        self.assert_only_initial(requests)
        self.assertEqual(self.baseline, original)

    def test_expansion_is_one_bounded_followup_with_new_linked_events(self):
        self.rows.extend(
            self.observation(f"pr-detail-{n:02}", "module", "lineage-a", 40, str(n))
            for n in range(18)
        )
        for row in self.rows[-18:]:
            row.signals = []

        def response(request):
            anchor = self.candidate(request, "process")
            return {"findings": [], "expand": [anchor["id"]]} if anchor else {}

        result, requests, client = self.apply(response)
        initial = [request for request in requests if request["phase"] == "initial"]
        expansions = [request for request in requests if request["phase"] == "expand"]
        self.assertEqual(result, self.baseline)
        self.assertEqual(len(initial), MAX_PACKETS)
        self.assertEqual(len(expansions), 1)
        self.assertEqual(client.review.call_count, MAX_PACKETS + 1)
        self.assertEqual([call.kwargs["deliberate"] for call in client.review.call_args_list],
                         [False] * MAX_PACKETS + [True])
        seen = {event["action_or_target"] for req in initial for event in req["events"]}
        new = {event["action_or_target"] for event in expansions[0]["events"] if event["links"]}
        self.assertTrue(new - seen)

    def test_expired_budget_skips_model(self):
        client = Mock()
        result = review_prediction(self.rows, self.baseline, client, -1.0)
        self.assertEqual(result, self.baseline)
        client.review.assert_not_called()

    def test_does_not_use_model_for_unrelated_background(self):
        rows = [self.observation("pr-background", "flow", "unrelated", 0)]
        rows[0].signals = []
        baseline = {"physical_id_set": [], "ta_physical_ids": {}}
        client = Mock()
        self.assertEqual(review_prediction(rows, baseline, client, monotonic() + 10), baseline)
        client.review.assert_not_called()


class ModelClientTests(unittest.TestCase):
    @staticmethod
    def connection(status, content=None, headers=None):
        response = MagicMock()
        response.status = status
        response.getheader.side_effect = (headers or {}).get
        response.__enter__.return_value = response
        document = {} if content is None else {
            "choices": [{"finish_reason": "stop", "message": {"content": content}}]
        }
        response.read1.side_effect = BytesIO(json.dumps(document).encode()).read
        connection = Mock()
        connection.getresponse.return_value = response
        return connection

    @staticmethod
    def client(budget=100_000_000):
        return ModelClient(
            Endpoint("judge.example.test", 443, "/v1/chat/completions", True, False),
            Model("test-model", 2, 3, "low"), "synthetic-test-key", budget,
        )

    def test_request_is_bounded_and_sent_only_to_configured_endpoint(self):
        connection = self.connection(200, '{"findings":[],"expand":[]}')
        settings = {
            "OPENAI_BASE_URL": "https://judge.example.test/v1", "OPENAI_API_KEY": "synthetic-test-key",
            "OPENAI_MODEL": '["deepseek-v4.1-flash"]',
        }
        with patch.dict(os.environ, settings, clear=True), patch(
            "oxmole.model_client.http.client.HTTPSConnection", return_value=connection
        ) as connect:
            client = ModelClient.from_environment(scene_count=3)
            self.assertIsNotNone(client)
            result = client.review("Return JSON", '{"events":[]}', deadline=monotonic() + 10)
        self.assertEqual(result, {"findings": [], "expand": []})
        connect.assert_called_once()
        self.assertEqual(connect.call_args.args, ("judge.example.test", None))
        self.assertGreater(connect.call_args.kwargs["timeout"], 0)
        self.assertLessEqual(connect.call_args.kwargs["timeout"], 10)
        method, path = connection.request.call_args.args
        wire = connection.request.call_args.kwargs
        self.assertEqual((method, path), ("POST", "/v1/chat/completions"))
        self.assertEqual(wire["headers"]["Authorization"], "Bearer synthetic-test-key")
        body = json.loads(wire["body"])
        self.assertEqual(body["model"], "deepseek-v4.1-flash")
        self.assertEqual(body["reasoning_effort"], "none")
        self.assertFalse(body["stream"])
        self.assertIsInstance(body["max_tokens"], int)
        connection.close.assert_called_once()

    def test_deep_request_uses_low_and_a_larger_output_allowance(self):
        connection = self.connection(200, '{"findings":[],"expand":[]}')
        settings = {
            "OPENAI_BASE_URL": "https://judge.example.test/v1", "OPENAI_API_KEY": "synthetic-test-key",
            "OPENAI_MODEL": '["deepseek-v4.1-flash"]',
        }
        with patch.dict(os.environ, settings, clear=True), patch(
            "oxmole.model_client.http.client.HTTPSConnection", return_value=connection,
        ):
            client = ModelClient.from_environment(scene_count=21)
            response = client.review("Return JSON", "{}", deadline=monotonic() + 10, deliberate=True)
        self.assertEqual(response, {"findings": [], "expand": []})
        body = json.loads(connection.request.call_args.kwargs["body"])
        self.assertEqual(body["reasoning_effort"], "low")
        self.assertEqual(body["max_tokens"], 3072)
        self.assertEqual(client.diagnostics()["deep_valid_responses"], 1)

    def test_reservations_limit_job_cost_and_byte_limit_prevents_request(self):
        connection = self.connection(200, '{"findings":[]}')
        client = self.client(budget=5000)
        with patch("oxmole.model_client.http.client.HTTPSConnection",
                   return_value=connection) as connect:
            deadline = monotonic() + 10
            self.assertIsNone(client.review("Return JSON", "数据" * 10_000, deadline=deadline))
            self.assertIsNotNone(client.review("Return JSON", "{}", deadline=deadline))
            self.assertIsNone(client.review("Return JSON", "{}", deadline=deadline))
        connect.assert_called_once()
        self.assertEqual(client.diagnostics()["oversized_inputs"], 1)
        self.assertEqual(client.diagnostics()["budget_skips"], 1)

    def test_redirect_rate_limit_and_duplicate_json_are_not_accepted(self):
        redirect = self.connection(302, headers={"Location": "https://unrelated.example.test/"})
        limited = self.connection(429, headers={"Retry-After": "20"})
        duplicate = self.connection(200, '{"findings":[],"findings":[]}')
        deadline = monotonic() + 10
        with patch("oxmole.model_client.http.client.HTTPSConnection",
                   side_effect=[redirect, limited, duplicate]) as connect:
            client = self.client()
            self.assertIsNone(client.review("Return JSON", "{}", deadline=deadline))
            self.assertIsNone(client.review("Return JSON", "{}", deadline=deadline))
            self.assertIsNone(client.review("Return JSON", "{}", deadline=deadline))
            self.assertEqual(connect.call_count, 2)
            fresh_client = self.client()
            self.assertIsNone(fresh_client.review("Return JSON", "{}", deadline=deadline))
        self.assertEqual(connect.call_count, 3)
        self.assertEqual(client.diagnostics()["http_302"], 1)
        self.assertEqual(client.diagnostics()["http_429"], 1)
        self.assertEqual(fresh_client.diagnostics()["invalid_responses"], 1)

if __name__ == "__main__":
    unittest.main()

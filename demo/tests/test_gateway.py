"""Exercise the real Go/Eino HTTP boundary against a local stub, never a paid API."""
import json
import os
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from submission_agent.agent.reviewer import ReviewSession
from submission_agent import runner


ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "go_review/bin/mole-review"


@unittest.skipUnless(BINARY.is_file(), "build Go reviewer to test its HTTP boundary")
class GatewayTests(unittest.TestCase):
    def invoke(self, unknown_id=False, with_usage=True, status=200, usage_override=None,
               invalid_json=False, try_next=False, run_submission=False, context_only=False, fenced_json=False,
               models=("deepseek-v4.1-flash",), status_by_model=None, truncate_first=False,
               weak=False, exclude=None, peer_quote=True, malformed_item=False):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, body))
                inputs = json.loads(body["messages"][1]["content"])["candidates"]
                target = "pr-demo-002" if run_submission else "pr-1"
                replies = []
                for i, candidate in enumerate(inputs, 1):
                    if candidate["physical_id"] != target:
                        replies.append({"i": i, "d": "uncertain"})
                        continue
                    quote = "Linked=only" if context_only else candidate["summary"].split(" | ")[-1]
                    replies.append({"i": len(inputs) + 1 if unknown_id else i, "d": "support",
                                    "t": ["TA0011" if run_submission else "TA0002"],
                                    "q": quote, "r": "supplied evidence"})
                    if candidate.get("context") and peer_quote:
                        replies[-1]["c"] = candidate["context"]["summary"].split(" | ")[-1]
                    if exclude is not None:
                        replies[-1].update(d="exclude", x=exclude)
                truncated = truncate_first and len(requests) == 1
                if malformed_item:
                    replies.extend([{"i": 2, "d": False}, {"i": 100, "d": "support"}])
                content = "invalid JSON" if invalid_json or truncated else json.dumps({"reviews": replies})
                if fenced_json:
                    content = f"```json\n{content}\n```"
                result = {"choices": [{"message": {"content": content},
                                       "finish_reason": "length" if truncated else "stop"}]}
                if with_usage:
                    result["usage"] = {"prompt_tokens": 100, "completion_tokens": 20}
                if usage_override is not None:
                    result["usage"] = usage_override
                self.send_response((status_by_model or {}).get(body["model"], status))
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(result).encode())

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            env = {"OPENAI_BASE_URL": f"http://127.0.0.1:{server.server_port}/v1",
                   "OPENAI_API_KEY": "local-test-key", "OPENAI_MODEL": json.dumps(models),
                   "MOLE_VERIFIED_TOKEN_LIMITS": "1"}
            candidate = {"candidate_id": "pr-1", "physical_id": "pr-1", "evidence_ids": ["pr-1"],
                         "tactics": ["TA0002"], "reasons": ["synthetic"], "summary": "Image=test.exe"}
            if context_only or weak:
                candidate["evidence_ids"].append("pr-linked")
            if weak:
                candidate.update(below_threshold=True, context={"physical_id": "pr-linked", "summary": "Image=peer.exe"})
            with patch.dict(os.environ, env):
                session = ReviewSession(BINARY)
                if run_submission:
                    with TemporaryDirectory() as output, patch.dict(os.environ, {
                        "DATA_PATH": str(ROOT / "demo/sample"), "ANSWER_PATH": output,
                    }), patch.object(runner, "ReviewSession", return_value=session):
                        self.assertEqual(runner.main(), 0)
                        answer = Path(output)
                        self.assertEqual((answer / "done.txt").stat().st_size, 0)
                        prediction = json.loads((answer / "SYNTHETIC/predict.json").read_text())
                        return requests, session, prediction
                batch = [candidate]
                if truncate_first:
                    batch.extend(dict(candidate, candidate_id=f"pr-{i}", physical_id=f"pr-{i}",
                                      evidence_ids=[f"pr-{i}"]) for i in (2, 3, 4))
                reviews, info = session.review(batch, "live")
                if try_next:
                    next_reviews, next_info = session.review([candidate], "live")
                    self.assertEqual((next_reviews, next_info["status"]), ([], "disabled"))
            return requests, session, reviews, info
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_single_request_top_level_effort_and_accounting(self):
        requests, session, reviews, info = self.invoke()
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0][0], "/v1/chat/completions")
        self.assertEqual(requests[0][1]["reasoning_effort"], "max")
        self.assertEqual(requests[0][1]["max_tokens"], 2000)
        self.assertEqual(info["status"], "ok")
        self.assertEqual(reviews[0]["candidate_id"], "pr-1")
        self.assertEqual((session.usage_reports, session.input_tokens, session.output_tokens), (1, 100, 20))
        self.assertAlmostEqual(session.accounted_yuan, 0.00036)

    def test_support_cannot_cite_only_the_linked_record(self):
        _, _, reviews, info = self.invoke(context_only=True)
        self.assertEqual((reviews[0]["decision"], info["status"]), ("uncertain", "ok"))

    def test_supported_models_use_their_own_effort_and_prices(self):
        profiles = {
            "glm-5.3-flash": .000136,
            "glm-5.3": .00136,
            "hy4": .00096,
        }
        for model, cost in profiles.items():
            with self.subTest(model=model):
                requests, session, _, info = self.invoke(models=(model, "hy4-flash"))
                self.assertEqual(info["status"], "ok")
                self.assertEqual(len(requests), 1)
                self.assertEqual((requests[0][1]["model"], requests[0][1]["reasoning_effort"]),
                                 (model, "max"))
                self.assertAlmostEqual(session.accounted_yuan, cost)

    def test_incompatible_primary_falls_back_within_submission(self):
        requests, session, prediction = self.invoke(
            models=("glm-5.3-flash", "deepseek-v4.1-flash", "hy4"),
            status_by_model={"glm-5.3-flash": 400}, run_submission=True,
        )
        self.assertEqual([(body["model"], body["reasoning_effort"]) for _, body in requests],
                         [("glm-5.3-flash", "max"), ("deepseek-v4.1-flash", "max")])
        self.assertNotIn("glm-5.3-flash", session.models)
        self.assertEqual((session.live_attempts, session.usage_reports), (2, 1))
        self.assertAlmostEqual(session.accounted_yuan, .01236)
        self.assertEqual(prediction["ta_physical_ids"]["TA0011"], ["pr-demo-002"])

    def test_unknown_effort_model_is_not_called(self):
        requests, session, reviews, info = self.invoke(models=("hy4-flash",))
        self.assertEqual((requests, session.live_attempts, reviews, info["status"]), ([], 0, [], "disabled"))

    def test_submission_applies_review_to_scenario_output(self):
        requests, session, prediction = self.invoke(run_submission=True, fenced_json=True)
        self.assertEqual(len(requests), 1)
        candidates = json.loads(requests[0][1]["messages"][1]["content"])["candidates"]
        candidate = next(c for c in candidates if c["physical_id"] == "pr-demo-002")
        self.assertEqual(candidate["context"]["physical_id"], "pr-demo-001")
        self.assertIn("DestinationIp=", candidate["summary"])
        self.assertIn("CommandLine=", candidate["context"]["summary"])
        self.assertNotIn("candidate_id", candidate)
        self.assertNotIn("evidence_ids", candidate)
        self.assertEqual(session.live_attempts, 1)
        self.assertEqual(prediction["ta_physical_ids"]["TA0011"], ["pr-demo-002"])
        self.assertEqual(prediction["physical_id_set"], [f"pr-demo-{i:03d}" for i in range(1, 5)])

    def test_invented_evidence_rejected_and_known_usage_settled(self):
        requests, session, reviews, info = self.invoke(unknown_id=True)
        self.assertEqual(len(requests), 1)
        self.assertEqual(info["status"], "failed")
        self.assertEqual(reviews, [])
        self.assertAlmostEqual(session.accounted_yuan, .00036)

    def test_invalid_model_json_still_settles_usage(self):
        _, session, reviews, info = self.invoke(invalid_json=True)
        self.assertEqual((reviews, info["status"]), ([], "failed"))
        self.assertAlmostEqual(session.accounted_yuan, .00036)

    def test_valid_verdict_survives_unusable_items(self):
        requests, _, reviews, info = self.invoke(malformed_item=True)
        self.assertEqual((len(requests), info["status"]), (1, "ok"))
        self.assertEqual([(r["candidate_id"], r["decision"]) for r in reviews], [("pr-1", "support")])

    def test_truncated_response_retries_smaller_batch_with_same_model(self):
        requests, session, reviews, info = self.invoke(truncate_first=True)
        self.assertEqual([len(json.loads(body["messages"][1]["content"])) for _, body in requests], [4, 2])
        self.assertEqual(info["attempted_models"], ["deepseek-v4.1-flash"] * 2)
        self.assertEqual(info["attempted_candidates"], [["pr-1", "pr-2", "pr-3", "pr-4"], ["pr-1", "pr-2"]])
        self.assertEqual((len(reviews), info["status"], session.usage_reports), (2, "ok", 2))

    def test_weak_support_requires_a_quote_from_linked_evidence(self):
        for quoted in (True, False):
            with self.subTest(quoted=quoted):
                _, _, reviews, _ = self.invoke(weak=True, peer_quote=quoted)
                self.assertEqual(reviews[0]["decision"], "support" if quoted else "uncertain")
                self.assertEqual(reviews[0]["evidence_ids"], ["pr-1", "pr-linked"] if quoted else ["pr-1"])

    def test_exclusion_requires_concrete_ground(self):
        for ground, expected in (("contradiction", "exclude"), ("missing", "uncertain")):
            with self.subTest(ground=ground):
                _, _, reviews, _ = self.invoke(exclude=ground)
                self.assertEqual(reviews[0]["decision"], expected)

    def test_reported_token_overrun_disables_further_live_calls(self):
        requests, session, reviews, info = self.invoke(
            usage_override={"prompt_tokens": 100, "completion_tokens": 2500}, try_next=True,
        )
        self.assertEqual(len(requests), 1)
        self.assertEqual((reviews, info["status"]), ([], "limit_exceeded"))
        self.assertAlmostEqual(session.accounted_yuan, .0202)

    def test_unknown_usage_retains_reservation(self):
        _, session, _, info = self.invoke(with_usage=False)
        self.assertEqual(info["status"], "ok")
        self.assertEqual(session.accounted_yuan, .032)

    def test_gateway_failure_does_not_retry(self):
        requests, session, reviews, info = self.invoke(status=429, models=("deepseek-v4.1-flash", "glm-5.3-flash"))
        self.assertEqual(len(requests), 1)
        self.assertEqual(info["status"], "failed")
        self.assertEqual(reviews, [])
        self.assertEqual(session.accounted_yuan, .012)

    def test_incomplete_usage_does_not_become_zero_cost(self):
        for usage in ({}, {"prompt_tokens": 100}, {"completion_tokens": 20}):
            with self.subTest(usage=usage):
                _, session, _, info = self.invoke(usage_override=usage)
                self.assertEqual(info["status"], "ok")
                self.assertEqual(session.accounted_yuan, .032)


if __name__ == "__main__":
    unittest.main()

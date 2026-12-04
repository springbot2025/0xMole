"""Exercise the real Go/Eino HTTP boundary against a local stub, never a paid API."""
import json
import os
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from submission_agent.agent.reviewer import MAX_OUTPUT_TOKENS, ReviewSession
from submission_agent import runner


ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "go_review/bin/mole-review"


@unittest.skipUnless(BINARY.is_file(), "build Go reviewer to test its HTTP boundary")
class GatewayTests(unittest.TestCase):
    def invoke(self, unknown_id=False, with_usage=True, status=200, usage_override=None,
               invalid_json=False, try_next=False, run_submission=False, context_only=False, fenced_json=False):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, body))
                review = {"candidate_id": "pr-1", "decision": "support", "tactics": ["TA0002"],
                          "evidence_ids": ["invented" if unknown_id else "pr-1"], "reason": "supplied evidence"}
                if run_submission:
                    review.update(candidate_id="pr-demo-002", tactics=["TA0011"], evidence_ids=["pr-demo-002"])
                if context_only:
                    review["evidence_ids"] = ["pr-linked"]
                content = "invalid JSON" if invalid_json else json.dumps({"reviews": [review]})
                if fenced_json:
                    content = f"```json\n{content}\n```"
                result = {"choices": [{"message": {"content": content}}]}
                if with_usage:
                    result["usage"] = {"prompt_tokens": 100, "completion_tokens": 20}
                if usage_override is not None:
                    result["usage"] = usage_override
                self.send_response(status)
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
                   "OPENAI_API_KEY": "local-test-key", "OPENAI_MODEL": '["deepseek-v4.1-flash"]',
                   "MOLE_VERIFIED_TOKEN_LIMITS": "1"}
            candidate = {"candidate_id": "pr-1", "physical_id": "pr-1", "evidence_ids": ["pr-1"],
                         "tactics": ["TA0002"], "reasons": ["synthetic"]}
            if context_only:
                candidate["evidence_ids"].append("pr-linked")
            with patch.dict(os.environ, env):
                session = ReviewSession(BINARY)
                if run_submission:
                    hit = {"physical_id": "pr-demo-002", "rule_id": "synthetic", "title": "Synthetic signal",
                           "level": "medium", "tactics": []}
                    with TemporaryDirectory() as output, patch.dict(os.environ, {
                        "DATA_PATH": str(ROOT / "demo/sample"), "ANSWER_PATH": output, "MOLE_RARITY": "1",
                    }), patch.object(runner, "ReviewSession", return_value=session), patch.object(
                        runner, "run_zircolite", return_value=([hit], {"status": "used"}),
                    ):
                        self.assertEqual(runner.main(), 0)
                        answer = Path(output)
                        self.assertEqual((answer / "done.txt").stat().st_size, 0)
                        prediction = json.loads((answer / "SYNTHETIC/predict.json").read_text())
                        return requests, session, prediction
                reviews, info = session.review([candidate], "live")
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
        self.assertEqual(requests[0][1]["reasoning_effort"], "none")
        self.assertEqual(requests[0][1]["max_tokens"], MAX_OUTPUT_TOKENS)
        self.assertEqual(info["status"], "ok")
        self.assertEqual(reviews[0]["candidate_id"], "pr-1")
        self.assertEqual((session.usage_reports, session.input_tokens, session.output_tokens), (1, 100, 20))
        self.assertAlmostEqual(session.accounted_yuan, 0.00036)

    def test_support_cannot_cite_only_the_linked_record(self):
        _, _, reviews, info = self.invoke(context_only=True)
        self.assertEqual((reviews, info["status"]), ([], "failed"))

    def test_submission_applies_review_to_scenario_output(self):
        requests, session, prediction = self.invoke(run_submission=True, fenced_json=True)
        self.assertEqual(len(requests), 1)
        content = requests[0][1]["messages"][1]["content"]
        candidates = json.loads(content.rsplit("\n\ncandidates: ", 1)[-1])
        candidate = next(c for c in candidates if c["physical_id"] == "pr-demo-002")
        self.assertEqual(candidate["votes"], ["sigma"])
        self.assertIn("Synthetic signal", candidate["vote_reasons"]["sigma"])
        self.assertTrue(candidate["local_reasons"])
        self.assertEqual(candidate["linked_evidence"]["physical_id"], "pr-demo-001")
        self.assertIn("DestinationIp=", candidate["summary"])
        self.assertIn("CommandLine=", candidate["linked_evidence"]["summary"])
        self.assertEqual(candidate["evidence_ids"], ["pr-demo-002", "pr-demo-001"])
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

    def test_reported_token_overrun_disables_further_live_calls(self):
        requests, session, reviews, info = self.invoke(
            usage_override={"prompt_tokens": 100, "completion_tokens": 4500}, try_next=True,
        )
        self.assertEqual(len(requests), 1)
        self.assertEqual((reviews, info["status"]), ([], "limit_exceeded"))
        self.assertAlmostEqual(session.accounted_yuan, .0362)

    def test_unknown_usage_retains_reservation(self):
        _, session, _, info = self.invoke(with_usage=False)
        self.assertEqual(info["status"], "ok")
        self.assertAlmostEqual(session.accounted_yuan, .048)

    def test_gateway_failure_does_not_retry(self):
        requests, session, reviews, info = self.invoke(status=429)
        self.assertEqual(len(requests), 1)
        self.assertEqual(info["status"], "failed")
        self.assertEqual(reviews, [])
        self.assertAlmostEqual(session.accounted_yuan, .048)

    def test_incomplete_usage_does_not_become_zero_cost(self):
        for usage in ({}, {"prompt_tokens": 100}, {"completion_tokens": 20}):
            with self.subTest(usage=usage):
                _, session, _, info = self.invoke(usage_override=usage)
                self.assertEqual(info["status"], "ok")
                self.assertAlmostEqual(session.accounted_yuan, .048)


if __name__ == "__main__":
    unittest.main()

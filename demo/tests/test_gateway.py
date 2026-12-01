"""Exercise the real Go/Eino HTTP boundary against a local stub, never a paid API."""
import json
import os
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import unittest
from unittest.mock import patch

from submission_agent.agent.reviewer import ReviewSession


ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "go_review/bin/mole-review"


@unittest.skipUnless(BINARY.is_file(), "build Go reviewer to test its HTTP boundary")
class GatewayTests(unittest.TestCase):
    def invoke(self, unknown_id=False, with_usage=True, status=200, usage_override=None):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, body))
                review = {"candidate_id": "pr-1", "decision": "support", "tactics": ["TA0002"],
                          "evidence_ids": ["invented" if unknown_id else "pr-1"], "reason": "supplied evidence"}
                result = {"choices": [{"message": {"content": json.dumps({"reviews": [review]})}}]}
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
            with patch.dict(os.environ, env):
                session = ReviewSession(BINARY)
                reviews, info = session.review([candidate], "live")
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
        self.assertEqual(requests[0][1]["max_tokens"], 2000)
        self.assertEqual(info["status"], "ok")
        self.assertEqual(reviews[0]["candidate_id"], "pr-1")
        self.assertAlmostEqual(session.accounted_yuan, 0.00036)

    def test_invented_evidence_rejected_and_reservation_retained(self):
        requests, session, reviews, info = self.invoke(unknown_id=True)
        self.assertEqual(len(requests), 1)
        self.assertEqual(info["status"], "failed")
        self.assertEqual(reviews, [])
        self.assertEqual(session.accounted_yuan, .032)

    def test_unknown_usage_retains_reservation(self):
        _, session, _, info = self.invoke(with_usage=False)
        self.assertEqual(info["status"], "ok")
        self.assertEqual(session.accounted_yuan, .032)

    def test_gateway_failure_does_not_retry(self):
        requests, session, reviews, info = self.invoke(status=429)
        self.assertEqual(len(requests), 1)
        self.assertEqual(info["status"], "failed")
        self.assertEqual(reviews, [])
        self.assertEqual(session.accounted_yuan, .032)

    def test_incomplete_usage_does_not_become_zero_cost(self):
        for usage in ({}, {"prompt_tokens": 100}, {"completion_tokens": 20}):
            with self.subTest(usage=usage):
                _, session, _, info = self.invoke(usage_override=usage)
                self.assertEqual(info["status"], "ok")
                self.assertEqual(session.accounted_yuan, .032)


if __name__ == "__main__":
    unittest.main()

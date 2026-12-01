import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from demo.__main__ import validate_prediction
from submission_agent.agent.reviewer import ReviewSession


ROOT = Path(__file__).resolve().parents[2]


class IntegrationTests(unittest.TestCase):
    def test_sample_end_to_end_with_explanations(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            result = subprocess.run([sys.executable, "-m", "demo", "--output", tmp,
                                     "--zircolite", "off", "--review", "off"],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            prediction = json.loads((output / "answers/SYNTHETIC/predict.json").read_text())
            self.assertEqual(prediction, {"ta_physical_ids": {"TA0002": ["pr-demo-001", "pr-demo-003"]},
                                          "physical_id_set": [f"pr-demo-{i:03d}" for i in range(1, 5)]})
            self.assertEqual((output / "answers/done.txt").stat().st_size, 0)
            self.assertIn("[排除] pr-demo-008", result.stdout)
            self.assertIn("[候选与关联]", result.stdout)
            report = json.loads((output / "diagnostics/SYNTHETIC/analysis.json").read_text())
            self.assertEqual(report["engine"]["status"], "disabled")
            self.assertEqual(report["review"]["accounted_yuan"], 0)

    def test_failure_removes_old_completion_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            (output / "answers").mkdir(parents=True)
            marker = output / "answers/done.txt"
            marker.write_text("")
            source = Path(tmp) / "empty"
            source.mkdir()
            result = subprocess.run([sys.executable, "-m", "demo", "--input", str(source),
                                     "--output", str(output)], cwd=ROOT, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(marker.exists())

    def test_trace_limit_does_not_limit_analyzed_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([sys.executable, "-m", "demo", "--output", tmp,
                                     "--zircolite", "off", "--limit", "1"],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads((Path(tmp) / "diagnostics/SYNTHETIC/analysis.json").read_text())
            self.assertEqual(report["event_count"], 8)
            self.assertEqual(len(report["events"]), 1)
            self.assertTrue(report["events_truncated"])
            self.assertEqual(len(report["prediction"]["physical_id_set"]), 4)

    def test_unknown_output_id_rejected(self):
        with self.assertRaises(ValueError):
            validate_prediction({"ta_physical_ids": {}, "physical_id_set": ["invented"]}, {"real"})

    def test_stale_other_scenario_is_not_marked_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp) / "answers/OLD/predict.json"
            old.parent.mkdir(parents=True)
            old.write_text('{"ta_physical_ids": {}, "physical_id_set": []}')
            result = subprocess.run([sys.executable, "-m", "demo", "--output", tmp,
                                     "--zircolite", "off"], cwd=ROOT, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((Path(tmp) / "answers/done.txt").exists())
            self.assertTrue(old.exists())

    @unittest.skipUnless((ROOT / "go_review/bin/mole-review").is_file(), "build Go reviewer to exercise real Eino")
    def test_real_go_eino_chain_with_mock_model(self):
        session = ReviewSession(ROOT / "go_review/bin/mole-review")
        candidates = [{"candidate_id": "pr-1", "physical_id": "pr-1", "evidence_ids": ["pr-1"],
                       "tactics": ["TA0002"], "reasons": ["synthetic evidence"]}]
        reviews, info = session.review(candidates, "mock")
        self.assertEqual(info["engine"], "eino")
        self.assertEqual(info["status"], "mock")
        self.assertEqual(reviews[0]["decision"], "uncertain")
        self.assertEqual(session.accounted_yuan, 0)

    def test_unverified_gateway_never_called(self):
        session = ReviewSession(ROOT / "go_review/bin/mole-review")
        with patch.dict(os.environ, {"MOLE_VERIFIED_TOKEN_LIMITS": "0"}):
            reviews, info = session.review([{"candidate_id": "pr-1"}], "live")
        self.assertEqual(reviews, [])
        self.assertIn(info["status"], {"disabled", "unavailable"})
        self.assertEqual(session.accounted_yuan, 0)


if __name__ == "__main__":
    unittest.main()

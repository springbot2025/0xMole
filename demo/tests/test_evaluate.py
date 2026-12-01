import unittest

from demo.evaluate import evaluate_documents


GOLD = {"ta_physical_ids": {"TA0002": ["a"]}, "physical_id_set": ["a", "b", "c", "d"],
        "storyline_attack_steps": {"S1": ["a", "b"], "S2": ["c", "d"]}}


class EvaluationTests(unittest.TestCase):
    def test_ta_is_independent_from_attack_ids(self):
        result = evaluate_documents(GOLD, {"ta_physical_ids": {"TA0002": ["a"]}, "physical_id_set": []})
        self.assertEqual(result["scorer"], "official_script")
        self.assertEqual(result["ta_stage"]["f1"], 1)
        self.assertEqual(result["physical_id_set"]["f1"], 0)
        self.assertEqual(result["score"], 30)

    def test_top_three_evidence_only(self):
        prediction = {"ta_physical_ids": {"TA0002": ["x", "y", "z", "a"]}, "physical_id_set": []}
        result = evaluate_documents(GOLD, prediction)
        self.assertEqual(result["ta_stage"]["true_positives"], 0)
        self.assertEqual(result["ta_stage"]["false_positives"], 1)
        self.assertEqual(result["ta_stage"]["false_negatives"], 1)
        self.assertEqual(result["submission_normalization"]["ta_extra_evidence_ignored"], 1)

    def test_coverage_changes_step_score_with_same_id_f1(self):
        first = evaluate_documents(GOLD, {"ta_physical_ids": {}, "physical_id_set": ["a", "b"]})
        second = evaluate_documents(GOLD, {"ta_physical_ids": {}, "physical_id_set": ["a", "c"]})
        self.assertEqual(first["physical_id_set"]["f1"], second["physical_id_set"]["f1"])
        self.assertAlmostEqual(first["storyline_attack_steps"]["score"], 2 / 3)
        self.assertEqual(second["storyline_attack_steps"]["score"], 1)
        self.assertEqual(first["storyline_attack_steps"]["hit_steps"], 1)
        self.assertEqual(second["storyline_attack_steps"]["hit_steps"], 2)

    def test_duplicate_ids_and_index_audit(self):
        result = evaluate_documents(GOLD, {"ta_physical_ids": {}, "physical_id_set": ["a", "a", "x"]},
                                    {"a": {}, "b": {}, "c": {}, "d": {}})
        self.assertEqual(result["physical_id_set"]["true_positives"], 1)
        self.assertEqual(result["physical_id_set"]["false_positives"], 1)
        self.assertEqual(result["submission_normalization"]["duplicate_physical_ids_ignored"], 1)
        self.assertEqual(result["unknown_prediction_ids"], ["x"])

    def test_empty_gold_and_prediction_use_official_denominator_semantics(self):
        result = evaluate_documents({"ta_physical_ids": {}, "physical_id_set": [], "storyline_attack_steps": {}},
                                    {"ta_physical_ids": {}, "physical_id_set": []})
        self.assertEqual(result["score"], 100)
        self.assertIsNone(result["unknown_prediction_ids"])


if __name__ == "__main__":
    unittest.main()

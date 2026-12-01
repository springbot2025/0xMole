import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from demo.data_pipeline import load_scenario


class DataTests(unittest.TestCase):
    def test_original_ids_locations_raw_and_sqlite_are_preserved(self):
        sample = Path(__file__).resolve().parents[1] / "sample" / "SYNTHETIC"
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "events.sqlite"
            events = load_scenario(sample, db)
            self.assertEqual(len(events), 8)
            self.assertEqual(events[0].physical_id, "pr-demo-001")
            self.assertEqual(events[0].linenumber, 1)
            self.assertIn("EncodedCommand", events[0].raw["CommandLine"])
            self.assertEqual(events[0].process_key, events[1].process_key)
            self.assertNotEqual(events[0].process_key, events[7].process_key)
            with sqlite3.connect(db) as connection:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], 8)

    def test_rejects_location_outside_scenario(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "data").mkdir()
            (root / "Label_Index.json").write_text(json.dumps({
                "pr-test": {"filepath": "../outside.json", "linenumber": 1}}))
            with self.assertRaisesRegex(ValueError, "escapes"):
                load_scenario(root, root / "events.sqlite")

    def test_rejects_zero_based_line_number(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "data").mkdir()
            (root / "Label_Index.json").write_text(json.dumps({
                "pr-test": {"filepath": "data/test.json", "linenumber": 0}}))
            with self.assertRaisesRegex(ValueError, "1-based"):
                load_scenario(root, root / "events.sqlite")


if __name__ == "__main__":
    unittest.main()

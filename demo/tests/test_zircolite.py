"""Keep the bundled Zircolite predicates in sync with the adapter input."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import unittest

import demo
from submission_agent.adapters.zircolite import RULE_FIELDS


class ZircoliteTests(unittest.TestCase):
    def test_rule_predicates_use_projected_fields(self):
        ruleset = (Path(__file__).resolve().parents[2] /
                   "参赛者初始Docker/submission_agent/adapters/zircolite/rules/demo_zircolite.json")
        with closing(sqlite3.connect(":memory:")) as db:
            columns = ", ".join((*RULE_FIELDS, "molephysicalid"))
            db.execute(f"CREATE TABLE logs ({columns})")
            for rule in json.loads(ruleset.read_text(encoding="utf-8")):
                for query in rule["rule"]:
                    with self.subTest(rule=rule["title"]):
                        db.execute(f"EXPLAIN {query}").fetchone()

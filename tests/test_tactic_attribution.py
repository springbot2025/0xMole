from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from time import monotonic
import unittest

from test_linux_audit_fallback import fixture, process
from oxmole.detection import Observation, _tactic_examples
from oxmole.investigator import EvidenceReview, _merge, _supports_attribution, investigate


class TacticAttribution(unittest.TestCase):
    def test_fill_an_unused_tactic_slot_without_blocking_new_reviewed_actions(self):
        stage = "TA0002"
        one = Observation("argv", 10., "text", "host", "audit", ("python", "invoked"),
                          (), (), [(stage, 86, "execution")], score=86, tactics={stage: 86},
                          audit_event=("sensor", "host", "stream", "boot", "10", "0", "11"))
        same = replace(one, ident="syscall")
        two = replace(one, ident="second", audit_event=(*one.audit_event[:-1], "12"))
        three = replace(one, ident="verified", audit_event=(*one.audit_event[:-1], "13"))
        ranked = _tactic_examples([one, same, two], stage)
        self.assertEqual(ranked, ["argv", "second", "syscall"])
        base = {"ta_physical_ids": {stage: ranked}, "physical_id_set": ranked.copy()}
        result = _merge([one, same, two, three], base, [(3, stage)])
        self.assertEqual(result["ta_physical_ids"][stage], ["argv", "second", "verified"])
        self.assertEqual(set(result["physical_id_set"]), {"argv", "second", "syscall", "verified"})

    def test_limited_examples_prioritize_independently_observed_actions(self):
        stage = "TA0003"
        effect = Observation("write1", 101., "windows", "host", "13", ("writer", "key"),
                             (("guid", "host", "actor1"),), (), [(stage, 85, "write")],
                             tactics={stage: 85})
        duplicate = replace(effect, ident="alias")
        independent = replace(effect, ident="write2", timestamp=105.)
        different = replace(effect, ident="write3", activity=("writer", "other-key"))
        inherited = replace(effect, ident="process", kind="process", activity=("launcher", ""),
                            signals=[], tactics={stage: 76})
        candidates = [effect, duplicate, independent, different, inherited]
        ids = _tactic_examples(candidates, stage)
        self.assertEqual(len(ids), 3)
        self.assertIn("write2", ids)
        self.assertIn("write3", ids)
        self.assertTrue(set(ids).isdisjoint({"process"}))
        self.assertEqual(len(set(ids) & {"alias", "write1"}), 1)
        self.assertEqual(_tactic_examples(candidates[::-1], stage), ids)

    def test_simultaneous_windows_records_and_unscoped_alternative_citations(self):
        stage = "TA0112"
        row = Observation("r0", 100., "windows", "host", "4719", ("", "4719"), (), (),
                          [(stage, 78, "control-change")], tactics={stage: 78})
        rows = [replace(row, ident=f"r{i}", windows_event=("host", "channel", str(i), 100.))
                for i in range(3)]
        copy = replace(rows[1], ident="r1-copy")
        self.assertEqual(_tactic_examples([*rows, copy], stage), ["r0", "r1", "r2"])
        other_source = [replace(r, windows_event=()) for r in rows]
        self.assertEqual(_tactic_examples(other_source, stage), ["r0", "r1", "r2"])

    def test_reviewed_selected_file_change_requires_cited_tactic_specific_support_twice(self):
        rows = list(process(fixture(target="/etc/cron.d/nightly")).values())
        base = {"physical_id_set": ["destination"], "ta_physical_ids": {}}
        def replay(screen_label, final_label, final_support):
            class Client:
                def review(self, prompt, payload, **kwargs):
                    packet = json.loads(payload)
                    alias = {rows[int(e["id"][1:])-1].ident: e["id"] for e in packet["events"]}
                    final = packet["phase"] == "final"
                    return {"findings": [{"id": alias["destination"], "confidence": "high",
                                         "tactic": final_label if final else screen_label,
                                         "support": [alias[final_support if final else "exec"]]}]}
            with ThreadPoolExecutor(max_workers=1) as pool:
                result, _ = investigate(rows, base, Client(), monotonic()+30, pool, True, None)
            return result
        self.assertEqual(replay("TA0003", "TA0003", "exec")["ta_physical_ids"], {"TA0003": ["destination"]})
        self.assertEqual(replay("TA0006", "TA0006", "exec"), base)
        self.assertEqual(replay("TA0006", "TA0003", "exec"), base)
        self.assertEqual(replay("TA0003", "TA0003", "rename"), base)

    def test_selected_neutral_effect_can_acquire_only_its_confirmed_tactic(self):
        rows = list(process(fixture(target="/etc/cron.d/nightly")).values())
        base = {"physical_id_set": ["destination"], "ta_physical_ids": {}}
        review = EvidenceReview(rows, base)
        idx = {row.ident: n for n, row in enumerate(review.rows)}
        i, j = idx["destination"], idx["exec"]
        anchor, peer = review.rows[i], review.rows[j]
        relation = review.neighbors(i)[j]
        self.assertTrue(_supports_attribution(anchor, peer, relation, "TA0003"))
        for invalid, connection, tactic in (
            (peer, "lineage", "TA0003"), (peer, relation, "TA0006"),
            (replace(peer, review_activity=("exe", "/tmp/other")), relation, "TA0003"),
            (replace(peer, audit_event=anchor.audit_event), relation, "TA0003"),
            (replace(peer, operation="open"), relation, "TA0003"),
            (replace(peer, host_identity="elsewhere"), relation, "TA0003"),
            (review.rows[idx["rename"]], relation, "TA0003")
        ):
            with self.subTest(invalid=invalid.ident, connection=connection, tactic=tactic):
                self.assertFalse(_supports_attribution(anchor, invalid, connection, tactic))
        claims = [(i, "TA0003"), (i, "TA0006")]
        self.assertEqual(_merge(rows, base, claims), base)
        result = _merge(rows, base, claims, verified_attributions={(i, "TA0003")})
        self.assertEqual(result, {"physical_id_set": ["destination"], "ta_physical_ids": {"TA0003": ["destination"]}})
        self.assertEqual(_merge(rows, base, [], verified_attributions=set(claims)), base)
        self.assertEqual(_merge(rows, base, claims, max_new_tactics=0, verified_attributions=set(claims)), base)

    def test_effect_requires_direct_stage_and_verified_process_relationship(self):
        root = Observation("process", 101., "ecar", "host", "process", ("program", ""), (), (), [])
        peer = replace(root, ident="file", kind="file", signals=[("TA0006", 85, "credential-source")])
        self.assertTrue(_supports_attribution(root, peer, "process-effect", "TA0006"))
        for invalid, relation in (
            (replace(peer, kind="process_end"), "process-effect"),
            (replace(peer, signals=[], tactics={"TA0006": 99}), "process-effect"),
            (peer, "pid"), (peer, "parent-child"), (peer, "account"),
        ):
            self.assertFalse(_supports_attribution(root, invalid, relation, "TA0006"))
        self.assertFalse(_supports_attribution(root, peer, "process-effect", "TA0112"))

import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
from unittest.mock import Mock

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.investigation_tools import visible_fields
from oxmole.investigator import EvidenceReview, investigate
from oxmole.review_observations import ReviewObservations
from oxmole.scene_review import survey_packets


EMPTY = {"physical_id_set": [], "ta_physical_ids": {}}


def generic(records):
    collector = ReviewObservations()
    for ident, record in records:
        collector.feed(ident, normalize(record), record)
    rows = []
    collector.apply(rows)
    return rows


def structured(action, clock=19):
    return {"_source_path":"data/workstation/telemetry.json", "hostname":"workstation",
            "operation":action, "timestamp":clock, "file_name":"restricted original file",
            "user_data":"untrusted large text"}


class ReviewObservationsTest(unittest.TestCase):
    def test_project_only_native_fields_and_observe_clock_scope(self):
        records = [("a", structured("create", 84)), ("b", structured("delete", "85.5")),
                   ("c", {"_source_path":"data/desk/events.log",
                          "raw_text":"2024-12-03T23:45:12.254+09:00 completed inode=1024 secret=fixture"}),
                   ("unknown", {"_source_path":"data/desk/events.log","raw_text":"completed inode=1024"})]
        rows = {r.ident:r for r in generic(records)}
        self.assertEqual(set(rows), {"a","b","c"})
        self.assertIsNone(rows["a"].timestamp)
        self.assertIsNone(rows["b"].timestamp)
        self.assertEqual(rows["c"].timestamp, 1733237112.254)
        self.assertIn("file_name#", rows["a"].review_activity[1])
        self.assertIn("inode#", rows["c"].review_activity[1])
        for row in rows.values():
            detail = " ".join(row.review_activity)
            self.assertFalse(any(x in detail for x in ("restricted", "untrusted", "fixture", "inode=1024")))
            self.assertFalse(row.keys or row.signals or row.corroborated_signals)

    def test_sampling_schema_and_examples_survives_input_reordering(self):
        examples = [(f"{name}-{i}", structured(f"action-{name}", 1700000000+i)) for name in range(210)
                    for i in range(6)]
        examples.append(("app", {"_source_path":"data/desk/events.log",
                                 "raw_text":"2024-12-03T23:45:12.254Z completed inode=512"}))
        result = {r.ident for r in generic(examples)}
        self.assertEqual(result, {r.ident for r in generic(reversed(examples))})
        self.assertEqual(len(result), 64*4+1)
        self.assertIn("app",result)

    def test_standalone_unlinked_records_can_start_but_cannot_confirm_a_finding(self):
        rows = generic([("a",structured("create")),("b",structured("delete"))])
        client = Mock()
        frames = []
        def propose(prompt, payload, **kwargs):
            frame = json.loads(payload)
            frames.append(frame)
            return {"findings":[{"id":"e1","tactic":"TA0010","support":["e2"],"confidence":"high"}]}
        client.review.side_effect = propose
        with ThreadPoolExecutor(max_workers=2) as executor:
            output, stats = investigate(rows,EMPTY,client,monotonic()+20,executor,False,Mock())
        self.assertEqual(output, EMPTY)
        self.assertEqual(stats["scene_survey_packets"], 1)
        self.assertTrue(frames)
        self.assertNotIn("restricted", json.dumps(frames))

    def test_large_survey_scans_before_graph_expansion_and_keeps_rare_operation(self):
        rows = [Observation(str(i),1700000000.+i,"zeek","","conn",
                            ("TCP flow state=sf",f"bytes out={100+i} in=40 pkts=2/3"),(),(),[])
                for i in range(1400)]
        rows.append(Observation("large",1700001000.,"zeek","","conn",
                                ("TCP flow state=sf","bytes out=991234 in=77 pkts=400/5"),(),(),[]))
        rows.append(Observation("refusal",1700000300.,"zeek","","conn",
                                ("TCP flow state=rej","bytes out=0 in=0 pkts=1/1"),(),(),[]))
        review = EvidenceReview(rows,EMPTY)
        lookups = Mock(wraps=review.neighbors)
        review.neighbors = lookups
        group, = survey_packets(review,set(),1)
        self.assertLessEqual(lookups.call_count, 8)
        self.assertTrue({"refusal","large"} <= {rows[i].ident for i in group})
        self.assertLessEqual(len(group),12)

    def test_large_survey_retains_a_unique_native_process_with_material_effect(self):
        owner = ("guid", "desk", "6ac8f486-8cab-46dc-a586-32e3a03bbcff")
        rows = [Observation(str(i),1700000000.+i,"windows","desk","process",
                            ("job.exe","job.exe"),(("guid","desk",str(i)),),(),[]) for i in range(600)]
        rows += [Observation("birth",1700000700.,"windows","desk","process",("worker.exe","worker.exe"),
                             (owner,),(),[]),
                 Observation("effect",1700000701.,"windows","desk","file",("worker.exe","output.txt"),
                             (owner,),(),[])]
        review = EvidenceReview(rows, EMPTY)
        groups = survey_packets(review,set(),1)
        self.assertTrue(any({"birth","effect"} <= {rows[i].ident for i in group} for group in groups))

    def test_reviewer_redacts_authorization_and_opaque_model_token(self):
        fake = "sk-"+"mocktoken1234"*3
        row = Observation("r", 1.,"json","node","unclassified",
                          ("Authorization: Basic YXNkZmdo", f"secret {fake} Bearer abc.def.ghi"),(),(),[])
        detail = " ".join(visible_fields(row))
        for private in (fake, "YXNkZmdo", "abc.def.ghi"):
            self.assertNotIn(private, detail)
        self.assertEqual(detail.count("[redacted]"),3)

    def test_unknown_schema_is_reviewable_without_exporting_free_text_or_labels(self):
        record={"_source_path":"data/node/records.json","telemetry":{"kind":"ignored","entry":"private message"},
                "secret":"fixture pass","label":"malicious","evil":1}
        row,=generic([("r",record)])
        title,detail=row.review_activity
        self.assertIn("entry",title)
        self.assertFalse(any(word in title+detail for word in ("private","fixture","malicious","secret","label","evil")))
        self.assertFalse(row.direct_facts or row.witnesses)

    def test_object_query_retrieves_exact_original_reference_without_attributing_intent(self):
        raw={"_source_path":"data/a/events.json","operation":"open","file_reference":"A72","hostname":"node"}
        rows=generic([("a",raw),("b",dict(raw,operation="close")),
                      ("c",dict(raw,_source_path="data/b/events.json",operation="change")),
                      ("d",dict(raw,file_reference="A73",operation="close"))])
        review=EvidenceReview(rows,EMPTY)
        index=next(i for i,r in enumerate(rows) if r.ident=="a")
        result=review.tools.query({"tool":"object","anchor":"e1"}, {"e1":index}, deadline=monotonic()+3)
        self.assertEqual([rows[i].ident for i in result],["b"])
        self.assertNotIn(result[0],review.neighbors(index))

    def test_local_syslog_header_and_http_path_do_not_disclose_tokens_or_invent_utc(self):
        rr=generic([("a",{"_source_path":"data/node/syslog.log","raw_text":"Dec  7 09:05:18 node sshd[55]: Failed publickey for somebody"}),
                    ("b",{"_source_path":"data/node/web_access.log","raw_text":
                          '10.5.1.3 - - [07/Dec/2020:18:18:18 +0000] "GET /repo?key=private-token HTTP/1.1" 200 8'})])
        rows={r.ident:r for r in rr}
        self.assertEqual(rows["a"].timestamp,None)
        self.assertIn("local clock",rows["a"].review_activity[1])
        self.assertNotIn("private-token",str(rows["b"].review_activity))

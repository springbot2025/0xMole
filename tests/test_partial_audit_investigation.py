import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from time import monotonic
import unittest

from oxmole.detection import Observation, collect, predict
from oxmole.investigator import EvidenceReview, investigate
from test_linux_audit_fragments import cmd, service


class PartialAuditInvestigation(unittest.TestCase):
    def test_shared_screen_does_not_make_independent_audit_requests_witnesses(self):
        def state(number, host):
            role = "audit-fragment-review"
            key = ("sensor", host, "native", "boot", str(1700000000 + number), "0", str(number))
            return Observation(str(number), float(number), "text", host, "audit",
                               ("audit", "request"), (), (), [], review_only=True, audit_event=key,
                               host_identity=host, review_role=role, review_group=(role, host, str(number)),
                               review_signals=[("", 64, role)])
        rows = [state(i, "a.local") for i in range(6)] + [state(6, "a.remote")]
        reviewer = EvidenceReview(rows, {"physical_id_set": []})
        groups = reviewer.fragment_packets(3)
        self.assertEqual(groups, [[0, 1, 2, 3], [4, 5], [6]])
        self.assertEqual(reviewer.fragment_packets(1), [groups[0]])
        self.assertEqual(reviewer.fragment_packets(0), [])
        packet, _ = reviewer.frame(reviewer.start(groups[0]), "screen")
        self.assertEqual([e["links"] for e in json.loads(packet)["events"]], [[], [], [], []])

    def run_model(self, records, answer):
        rows = collect(list(records.items()), True)
        local = predict([row for row in rows if not row.review_only])
        packets = []

        class Client:
            def review(self, prompt, payload, **kwargs):
                packet = json.loads(payload)
                packets.append(packet)
                return answer(packet)

        with ThreadPoolExecutor(max_workers=1) as pool:
            prediction, stats = investigate(rows, local, Client(), monotonic()+15, pool, False, None)
        return prediction, stats, packets

    def test_sparse_raw_row_can_inquire_but_cannot_self_corroborate(self):
        records = {"original": cmd(["touch", ".local-file"], 10, 2)}
        def invented(packet):
            event = packet["events"][0]
            return {"findings": [{"id": event["id"], "support": [event["id"], "e999"],
                                  "tactic": "TA0005", "confidence": "high"}],
                    "queries": [{"tool": "object", "anchor": event["id"]}]}
        result, stats, packets = self.run_model(records, invented)
        self.assertEqual([p["phase"] for p in packets], ["screen"])
        self.assertEqual(stats["fragment_singletons"], 1)
        self.assertEqual(result["physical_id_set"], [])

    def test_protected_service_request_only_permits_its_confirmed_effect(self):
        records = {"request": cmd(["systemctl", "stop", "auditd"], 2, 13),
                   "result": service("auditd",False,3,14)}
        for stage, expected in (("TA0112", ["request"]), ("TA0010", [])):
            def response(packet):
                event = next(e for e in packet["events"] if e["context"]["role"]=="audit-fragment-review")
                return {"findings": [{"id": event["id"], "support": event["links"],
                                      "tactic": stage, "confidence": "high"}]}
            result, _, packets = self.run_model(records, response)
            self.assertIn("final", [p["phase"] for p in packets])
            self.assertEqual(result["physical_id_set"], expected)

    def test_object_query_is_exact_case_scoped_and_context_only(self):
        row = collect([("original", cmd(["touch", ".Example"], 10, 2))], True)[0]
        def related(ident, target):
            return replace(row, ident=ident, activity=("observed", target), review_role="",
                           review_group=(), review_signals=[], review_activity=None)
        close = related("same-name", ".Example")
        rows = [row, close, related("different-case", ".example"), related("prefix", ".Example.old"),
                replace(close, ident="different-host", host="other")]
        reviewer = EvidenceReview(rows, {"physical_id_set":[]})
        result = reviewer.tools.query({"tool":"object","anchor":"e1"}, {"e1":0}, deadline=monotonic()+1)
        self.assertEqual(result,[1])
        lane = reviewer.start([0])
        lane.indices.extend(result)
        self.assertEqual(reviewer.frame(lane,"investigate")[1]["e1"][1],set())

    def test_local_clock_is_searchable_only_in_its_original_date_and_file(self):
        def record(path,day,kind,serial,seconds,args):
            return {"_source_path":path,
                    "raw_text":f"type={kind} msg=audit({day} 06:04:{seconds:02d}.125:{serial}) : {args}"}
        path = "data/host/audit.log"
        one = record(path,"04/05/24","EXECVE",16,12,"argc=2 a0=touch a1=.hidden")
        root = collect([("a",one)],True)[0]
        def peer(ident,path,day):
            doc=record(path,day,"EXECVE",17,14,"argc=2 a0=touch a1=.second")
            return collect([(ident,doc)],True)[0]
        rows=[root,peer("near",path,"04/05/24"),peer("other-date",path,"05/04/24"),
              peer("other-file","data/host/else/audit.log","04/05/24"),
              replace(root,ident="epoch",audit_event=(),timestamp=21852.125)]
        reviewer=EvidenceReview(rows,{"physical_id_set":[]})
        docs=json.loads(reviewer.frame(reviewer.start([0]),"screen")[0])["events"]
        self.assertIsNone(docs[0]["t"])
        self.assertEqual(docs[0]["local_time"],"04/05/24 06:04:12.125")
        self.assertEqual(reviewer.tools.query({"tool":"timeline","anchor":"e1","seconds":5},
                                               {"e1":0},deadline=monotonic()+1),[1])

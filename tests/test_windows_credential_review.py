import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
from xml.etree import ElementTree as ET

from oxmole.detection import collect, predict
from oxmole.investigator import investigate


def record(number, *, eid=5379, seconds=0, code="0", count="2", audit="0x8020000000000000",
           host="laptop.example", provider="Microsoft-Windows-Security-Auditing", channel="Security",
           session="0x456", client="600", start="2024-02-01T01:01:01Z"):
    root = ET.Element("Event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name=provider)
    ET.SubElement(system, "TimeCreated", SystemTime=f"2024-02-02T{seconds//3600:02d}:{seconds//60%60:02d}:{seconds%60:02d}Z")
    for key, value in dict(Computer=host, EventID=str(eid), EventRecordID=str(number), Keywords=audit, Channel=channel).items():
        ET.SubElement(system, key).text = value
    data = ET.SubElement(root, "EventData")
    for key, value in dict(SubjectLogonId=session, ClientProcessId=client, ProcessCreationTime=start,
                           ReturnCode=code, CountOfCredentialsReturned=count, ReadOperation="%%8100").items():
        if value is not None:
            ET.SubElement(data, "Data", Name=key).text = value
    return {"_source_path":"data/laptop/security.xml", "raw_text":ET.tostring(root, encoding="unicode")}


def capture(documents, large_job=False):
    rows = collect(documents, True)
    base = predict([r for r in rows if not r.review_only])
    frames = []
    class AdversarialReply:
        def review(self, prompt, payload, **kwargs):
            events = json.loads(payload)["events"]
            frames.append([(rows[int(e["id"][1:])-1].ident, e) for e in events])
            return {"findings":[{"id": e["id"], "tactic": "TA0006", "confidence":"high",
                                 "support":[peer["id"] for peer in events if peer is not e]} for e in events]}
    with ThreadPoolExecutor(max_workers=1) as pool:
        result, _ = investigate(rows, base, AdversarialReply(), monotonic()+10, pool, large_job, None)
    return rows, frames, result


class WindowsCredentialReviewTests(unittest.TestCase):
    def test_unlinked_requests_reach_one_screen_with_distinct_outcomes(self):
        docs = [("returned",record(11)), ("empty",record(12,count="0")),
                ("failed",record(13,code="0xC0000225",count="0")),
                ("vault",record(14,eid=5382,count=None)), ("unknown",record(15,code=None)),
                ("missing-client",record(16,client=None,start=None)),
                ("inconsistent",record(17,audit="0x8010000000000000"))]
        for large_job in (False, True):
            with self.subTest(large_job=large_job):
                rows, frames, result = capture(docs, large_job)
                self.assertEqual(len(frames), 1)
                shown = dict(frames[0])
                self.assertEqual(set(shown), {i for i, _ in docs})
                self.assertTrue(all(not e["links"] for e in shown.values()))
                self.assertIn("2 credential entries returned", shown["returned"]["action_or_target"])
                self.assertIn("0 credential entries returned", shown["empty"]["action_or_target"])
                self.assertIn("Request failed", shown["failed"]["action_or_target"])
                self.assertIn("unreported", shown["vault"]["action_or_target"])
                self.assertIn("unverified", shown["unknown"]["action_or_target"])
                self.assertIn("unverified", shown["inconsistent"]["action_or_target"])
                self.assertFalse(result["physical_id_set"])
                self.assertEqual(result, predict(collect(docs)))

    def test_duplicate_and_conflicting_copies(self):
        docs = [("01",record(1)), ("02",record(1)), ("03",record(2)), ("04",record(2,count="9"))]
        _, frames, _ = capture(docs)
        self.assertEqual([i for i,_ in frames[0]], ["01"])

    def test_provider_and_channel_identity_and_actor_scope(self):
        docs = [("spoof",record(1, provider="Other-Security-Auditing")), ("wrong",record(2,channel="System")),
                ("a",record(3)), ("b",record(3,host="laptop.other")), ("c",record(4,session="0x457"))]
        rows = collect(docs, True)
        groups = {r.ident:r.review_group for r in rows if r.review_signals}
        self.assertEqual(set(groups), {"a","b","c"})
        self.assertEqual(len(set(groups.values())), 3)

    def test_a_payload_field_cannot_replace_the_provider_audit_outcome(self):
        doc = record(20, audit="0x8010000000000000")
        root = ET.fromstring(doc["raw_text"])
        ET.SubElement(root.find("EventData"), "Data", Name="Keywords").text = "0x8020000000000000"
        doc["raw_text"] = ET.tostring(root, encoding="unicode")
        _, frames, result = capture([("entry", doc)])
        self.assertIn("outcome unverified", frames[0][0][1]["action_or_target"])
        self.assertFalse(result["physical_id_set"])

    def test_repeated_operations_do_not_crowd_out_other_outcomes(self):
        docs = [(str(i),record(i,seconds=i)) for i in range(200)]
        docs += [("failed",record(300,seconds=230,code="5",count="0")),
                 ("empty",record(301,seconds=231,count="0")), ("vault",record(302,eid=5382,seconds=232,count=None))]
        docs += [(f"later{i}",record(400+i,seconds=3600*i)) for i in range(1,10)]
        rows, frames, result = capture(docs, True)
        self.assertLessEqual(sum(bool(row.review_signals) for row in rows),16)
        shown = {i for frame in frames for i,_ in frame}
        self.assertTrue({"failed","empty","vault"} <= shown)
        self.assertEqual(result["physical_id_set"],[])

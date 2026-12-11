from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from time import monotonic
import unittest
from unittest.mock import Mock
from xml.etree import ElementTree as ET

from oxmole.detection import collect, predict
from oxmole.investigator import EvidenceReview, investigate
from oxmole.investigation_coverage import coverage_packets


IMAGE = r"c:\users\case\downloads\sample.exe"
NATIVE = r"\device\harddiskvolume4\users\case\downloads\sample.exe"
EMPTY = {"physical_id_set": [], "ta_physical_ids": {}}


def xml(eid, sec, *, host="node.lab", partition="one", **values):
    root = ET.Element("Event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name="Microsoft-Windows-Security-Auditing")
    for k,v in (("EventID", eid), ("Channel", "Security"), ("Computer", host)):
        ET.SubElement(system, k).text = str(v)
    stamp = datetime(2025,9,1,tzinfo=timezone.utc) + timedelta(seconds=sec)
    ET.SubElement(system,"TimeCreated",SystemTime=stamp.isoformat())
    data = ET.SubElement(root,"EventData")
    for k,v in values.items():
        ET.SubElement(data,"Data",Name=k).text = str(v)
    return {"_source_path":f"data/{partition}/security.xml","raw_text":ET.tostring(root,encoding="unicode")}


def series():
    return {"launch":xml(4688,1,NewProcessId="0x1c4",NewProcessName=IMAGE), **{
        f"socket{i}":xml(5156, 10+i, Application=NATIVE, ProcessID="452", Direction="outbound",
                       SourceAddress="10.0.2.6",SourcePort=51400+i,DestAddress="10.0.4.7",DestPort="443",Protocol="6")
        for i in range(2)}}


class SecurityProcessEvidence(unittest.TestCase):
    def test_sparse_permits_exposed_without_becoming_local_or_model_verdicts(self):
        rows = collect(series().items(), True)
        reviewer = EvidenceReview(rows, EMPTY)
        group, = coverage_packets(reviewer, set(), 2)
        self.assertEqual({rows[i].ident for i in group},set(series()))
        payload, _ = reviewer.frame(reviewer.start(group), "screen")
        self.assertEqual(sum(bool(e["transaction_context"]) for e in json.loads(payload)["events"]), 3)
        self.assertEqual(predict([row for row in rows if not row.review_only]), EMPTY)
        def always_agree(_prompt, payload, **options):
            events = json.loads(payload)["events"]
            return {"findings":[{"id":e["id"],"support":e["links"],"tactic":"TA0011","confidence":"high"}
                                for e in events]}
        client = Mock()
        client.review.side_effect = always_agree
        with ThreadPoolExecutor(2) as ex:
            res, stats = investigate(rows, EMPTY, client, monotonic()+10, ex, False, Mock())
        self.assertEqual(stats["unseeded_source_packets"], 1)
        self.assertEqual(res, EMPTY)

    def test_bounds_and_namespaces_reject_false_owner(self):
        for case in ("close", "reuse", "same second", "wrong host", "wrong partition", "other path", "one socket"):
            with self.subTest(case=case):
                data = series()
                if case in {"close","reuse"}:
                    data["replacement"] = (xml(4689,6,ProcessId="452") if case=="close"
                                           else xml(4688,6,NewProcessId="452",NewProcessName=r"c:\windows\system32\other.exe"))
                elif case == "same second":
                    data["alias"] = xml(4688,1,NewProcessId="452",NewProcessName=IMAGE)
                elif case == "other path":
                    data["launch"] = xml(4688,1,NewProcessId="452",NewProcessName=IMAGE.replace("downloads","desktop"))
                elif case == "wrong partition":
                    data["launch"]["_source_path"] = "data/two/security.xml"
                elif case == "wrong host":
                    data["launch"] = xml(4688,1,host="node.other",NewProcessId="452",NewProcessName=IMAGE)
                else:
                    data.pop("socket0")
                self.assertFalse(coverage_packets(EvidenceReview(collect(data.items(),True), EMPTY),set(),2))

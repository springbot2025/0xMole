"""Parent/child evidence has direction even when both process instances are known."""
import json
import unittest

from oxmole.detection import _document_open, collect, predict
from oxmole.event import normalize
from oxmole.hybrid import _cited_findings
from oxmole.investigator import EvidenceReview


OFFICE = r"C:\Program Files\Microsoft Office\root\Office16"
WORD = OFFICE + r"\WINWORD.EXE"
DOC = r"C:\Users\employee\Documents\meeting notes.docx"
ID_PARENT = "11111111-1111-4111-8111-111111111111"
ID_CHILD = "22222222-2222-4222-8222-222222222222"


def process(image, command, pid, ppid, ident, actor, sec):
    return {"_source_path": "data/client/ecar.json", "hostname": "client.lab", "pid": pid,
            "ppid": ppid, "objectID": ident, "actorID": actor, "timestamp_ms": 1750000000000 + sec * 1000,
            "object": "PROCESS", "action": "CREATE", "properties": {"image_path": image, "command_line": command}}


def observations(review=True):
    parent = process(WORD, f'"{WORD}" /n "{DOC}" /o ""', 123, 91, ID_PARENT, "", 0)
    shell = r"C:\Windows\System32\cmd.exe"
    child = process(shell, f'"{shell}" /c echo fixture', 456, 123, ID_CHILD, ID_PARENT, 10)
    rows = collect([("document", parent), ("child", child)], review)
    rows[1].signals = [("TA0002", 91, "independent-child-evidence")]
    return rows


class DocumentLineage(unittest.TestCase):
    def test_child_signal_does_not_label_the_open(self):
        for review in (False, True):
            with self.subTest(review=review):
                out = predict(observations(review))
                self.assertEqual(out["physical_id_set"], ["child"])
                self.assertEqual(out["ta_physical_ids"]["TA0002"], ["child"])

    def test_parent_child_edge_remains_visible_and_directional(self):
        rows = observations()
        reviewer = EvidenceReview(rows, predict(rows))
        lane = reviewer.start([1])
        payload, evidence = reviewer.frame(lane, "screen")
        events = {e["id"]: e for e in json.loads(payload)["events"]}
        self.assertEqual(events["e1"]["provenance"]["e2"], "parent-child")
        self.assertEqual(events["e2"]["provenance"]["e1"], "parent-child")
        findings = [{"confidence": "high", "tactic": "TA0002", "id": a, "support": [b]}
                    for a, b in (("e1", "e2"), ("e2", "e1"))]
        self.assertEqual(list(_cited_findings({"findings": findings}, evidence)), [(1, "TA0002", (0,))])

    def test_independent_parent_fact_still_qualifies(self):
        rows = observations()
        rows[0].corroborated_signals = [("TA0001", 92, "independently-established-document-source")]
        out = predict(rows)
        self.assertEqual(set(out["physical_id_set"]), {"document", "child"})
        self.assertEqual(out["ta_physical_ids"]["TA0001"], ["document"])
        self.assertEqual(out["ta_physical_ids"]["TA0002"], ["child"])

    def test_operand_must_be_an_ordinary_document_for_that_application(self):
        def is_open(image, cmd):
            return _document_open(normalize(process(image, cmd, 123, 91, ID_PARENT, "", 0)))
        for app, ext in (("winword", "docx"), ("excel", "xlsx"), ("powerpnt", "pptx")):
            image = OFFICE + "\\" + app + ".exe"
            self.assertTrue(is_open(image, f'"{image}" "C:\\Users\\a\\notes.{ext}"'))
        for image, cmd in ((WORD, f'"{WORD}" "{DOC}m"'), (WORD, f'"{WORD}" /mExample "{DOC}"'),
                           (WORD, f'"{WORD}" "{DOC}" /another'), (WORD, f'"{WORD}" "\\\\server\\share\\a.docx"'),
                           (WORD, f'"{WORD}" "{DOC}.exe"'), (WORD, f'"{WORD}" "C:\\a.xlsx"'),
                           (WORD, f'"{WORD.replace("C:", "D:")}" "{DOC}"'),
                           (r"C:\Temp\winword.exe", f'"{WORD}" "{DOC}"')):
            with self.subTest(image=image, cmd=cmd):
                self.assertFalse(is_open(image, cmd))

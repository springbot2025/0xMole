"""End-to-end native Windows matches with unchanged SQL and physical record IDs."""
import unittest

from oxmole.detection import collect, predict
from oxmole.event import normalize
from oxmole.windows_open_rules import WindowsOpenRules, catalog


def event(provider="Microsoft-Windows-Eventlog", channel="Security", number=1102, record_id=75):
    return {"_source_path": "data/collector/windows.jsonl", "SourceModuleType": "im_msvistalog",
            "Hostname": "workstation.example", "EventID": number, "RecordNumber": record_id,
            "EventTime": "2024-03-10T03:00:00Z", "Channel": channel, "SourceName": provider}


def matched(records):
    hits = WindowsOpenRules()
    for ident, record in records:
        original = {}
        normalized = normalize(record, windows_values=original)
        hits.feed(ident, normalized, original)
    rows = []
    hits.apply(rows)
    return {r.ident: r for r in rows}


class WindowsOpenRulesTests(unittest.TestCase):
    def test_original_publisher_and_channel_required_by_release_sql(self):
        actual = event()
        records = [("actual", actual),
                   ("normal", event(provider="Microsoft-Windows-Security-Auditing")),
                   ("other-channel", event(channel="Application")),
                   ("no-identity", event(record_id=0))]
        rows = matched(records)
        self.assertEqual(set(rows), {"actual"})
        row = rows["actual"]
        self.assertTrue(row.review_only)
        self.assertEqual(row.review_role, "open-rule-match")
        self.assertTrue(any("d99b79d2-0a6f-4f46-ad8b-260b6e17f982" in reason and "Florian Roth" in reason
                            for _, _, reason in row.review_signals))
        self.assertEqual(predict([row])["physical_id_set"], [])
        self.assertTrue(any(r.ident == "actual" and any("Zircolite/" in reason for _, _, reason in r.review_signals)
                            for r in collect(iter(records), review_context=True)))

    def test_xml_and_winlogbeat_read_without_converting_original_values_to_lowercase(self):
        xml = '<Event><System><Provider Name="Microsoft-Windows-Eventlog"/><EventID>1102</EventID><EventRecordID>75</EventRecordID><Computer>workstation.example</Computer><Channel>Security</Channel></System><EventData><Data Name="Channel">Other</Data></EventData></Event>'
        beat = {"_source_path": "data/collector/win.jsonl", "agent":{"type":"winlogbeat"},
                "winlog":{"provider_name":"Microsoft-Windows-Eventlog","channel":"Security",
                          "event_id":1102,"record_id":75,"computer_name":"workstation.example"}}
        for raw in ({"_source_path":"data/collector/events.xml","raw_text":xml}, beat):
            self.assertIn("r", matched([("r",raw)]))
        spoof = {**beat, "winlog": {**beat["winlog"], "provider_name": "Other",
                                     "event_data": {"Provider_Name":"Microsoft-Windows-Eventlog"}}}
        self.assertFalse(matched([("r",spoof)]))

    def test_full_release_and_deterministic_match_representative(self):
        routes, _ = catalog()
        variants = {id(r) for v in routes.values() for r in v}
        self.assertEqual(len(variants), 4529)
        records = [(ident, event(record_id=i+1)) for i,ident in enumerate(["z","m","a"])]
        self.assertEqual(set(matched(records)), {"a"})
        self.assertEqual(set(matched(reversed(records))), {"a"})

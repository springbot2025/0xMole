"""Offline tests for cold Windows context and credential evidence scope."""

import unittest
from xml.etree import ElementTree

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.windows_cold_context import refine_windows_cold, windows_cold_fact


_IMAGE = r"C:\Users\analyst\Desktop\fixture.exe"
_SHELL = r"C:\Windows\System32\cmd.exe"
_GUID = "{11111111-1111-1111-1111-111111111111}"
_START = "2026-07-12 07:00:04.000"


def _entry(ident, kind, second, *, short_host="fixture", sysmon=False, **fields):
    root = ElementTree.Element("Event")
    system = ElementTree.SubElement(root, "System")
    provider = "Microsoft-Windows-Sysmon" if sysmon else "Microsoft-Windows-Security-Auditing"
    channel = "Microsoft-Windows-Sysmon/Operational" if sysmon else "Security"
    ElementTree.SubElement(system, "Provider", Name=provider)
    ElementTree.SubElement(system, "Channel").text = channel
    ElementTree.SubElement(system, "EventID").text = str(kind)
    ElementTree.SubElement(system, "Computer").text = f"{short_host}.example.test"
    ElementTree.SubElement(system, "TimeCreated", SystemTime=f"2026-07-12T07:00:{second:02}Z")
    data = ElementTree.SubElement(root, "EventData")
    for name, value in fields.items():
        ElementTree.SubElement(data, "Data", Name=name).text = value
    event = normalize({
        "_source_path": "data/fixture/windows_events.xml",
        "raw_text": ElementTree.tostring(root, encoding="unicode"),
    })
    row = Observation(ident, event.timestamp, event.source, event.host, str(kind),
                      (event.image, event.target), (), (), [])
    return row, windows_cold_fact(event)


def _launch(description="System inventory", start=_START):
    return _entry("launch", 1, 4, sysmon=True, Image=_IMAGE, ParentImage=_SHELL,
                  ProcessGuid=_GUID, ProcessId="624", LogonId="0x8888",
                  IntegrityLevel="High", OriginalFileName="fixture.exe",
                  Description=description, CommandLine="fixture.exe", UtcTime=start)


def _mirror():
    return _entry("launch-mirror", 4688, 4, NewProcessName=_IMAGE, ParentProcessName=_SHELL,
                  NewProcessId="0x270", SubjectLogonId="0x8888", CommandLine="fixture.exe")


def _signature(valid=False):
    return _entry("self-image", 7, 4, sysmon=True, Image=_IMAGE, ImageLoaded=_IMAGE,
                  ProcessGuid=_GUID, Signed="true" if valid else "false",
                  SignatureStatus="Valid" if valid else "Unavailable")


def _audit(ident, event_id, *, scope="0x8888", failure=False):
    return _entry(ident, event_id, 5, ClientProcessId="624", SubjectLogonId=scope,
                  ProcessCreationTime="2026-07-12T07:00:04.001Z",
                  CountOfCredentialsReturned="2", ReturnCode="1" if failure else "0",
                  Keywords="0x8020000000000000")


def _review(entries):
    refine_windows_cold([(row, fact) for row, fact in entries if fact is not None], review_context=True)
    return {row.ident: row for row, _ in entries}


class ColdWindowsTests(unittest.TestCase):
    def test_metadata_and_independent_unsigned_load_only_nominate_review(self):
        standalone = _review([_launch()])
        self.assertEqual(standalone["launch"].review_signals, [])
        rows = _review([_launch(), _signature()])
        self.assertTrue(rows["launch"].review_signals)
        self.assertEqual(rows["launch"].review_group, rows["self-image"].review_group)
        self.assertIn("PE description", rows["launch"].review_note)
        self.assertTrue(all(not row.corroborated_signals for row in rows.values()))

    def test_signed_executables_and_setup_metadata_do_not_nominate(self):
        for launch, signature in ((_launch(), _signature(valid=True)),
                                  (_launch("Vendor signed installer"), _signature())):
            rows = _review([launch, signature, _audit("manager", 5379), _audit("vault", 5382)])
            self.assertEqual(rows["launch"].review_signals, [])
            self.assertEqual(rows["launch"].corroborated_signals, [])

    def test_credential_reads_require_exact_actor_and_matching_native_launch_clock(self):
        valid = _review([_launch(), _mirror(), _signature(),
                         _audit("manager", 5379), _audit("vault", 5382)])
        proven = {row.ident for row in valid.values() if row.corroborated_signals}
        self.assertEqual(proven, {"launch", "launch-mirror"})
        self.assertEqual({signal[0] for signal in valid["launch"].corroborated_signals}, {"TA0006"})
        self.assertTrue(valid["manager"].review_keys)
        self.assertEqual(valid["manager"].review_group, valid["vault"].review_group)

        for vault in (_audit("vault", 5382, scope="0x9999"), _audit("vault", 5382, failure=True)):
            mismatched = _review([_launch(), _signature(), _audit("manager", 5379), vault])
            self.assertEqual(mismatched["launch"].corroborated_signals, [])
            self.assertEqual(mismatched["vault"].review_group, ())

        shifted = _review([_launch(start="2026-07-12 18:00:04.000"), _signature(),
                           _audit("manager", 5379), _audit("vault", 5382)])
        self.assertEqual(shifted["launch"].corroborated_signals, [])
        self.assertTrue(shifted["launch"].review_signals)
        self.assertIn("clocks differ", shifted["manager"].review_note)


if __name__ == "__main__":
    unittest.main()

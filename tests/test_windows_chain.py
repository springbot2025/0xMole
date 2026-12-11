"""Offline regression fixtures for staged-image provenance."""

import unittest
from xml.etree import ElementTree

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.windows_chain_context import refine_windows_chains, windows_chain_fact


_ARTIFACT = r"C:\Users\Public\fixture\sample.exe"
_GUID = "{11111111-1111-1111-1111-111111111111}"
_OTHER_GUID = "{22222222-2222-2222-2222-222222222222}"


def _event(ident, event_id, second, *, host="facility.corp.example", **fields):
    security = event_id == 4698
    root = ElementTree.Element("Event")
    header = ElementTree.SubElement(root, "System")
    provider = "Microsoft-Windows-Security-Auditing" if security else "Microsoft-Windows-Sysmon"
    ElementTree.SubElement(header, "Provider", Name=provider)
    ElementTree.SubElement(header, "Computer").text = host
    ElementTree.SubElement(header, "EventID").text = str(event_id)
    ElementTree.SubElement(header, "TimeCreated", SystemTime=f"2026-11-08T03:12:{second:02}Z")
    data = ElementTree.SubElement(root, "EventData")
    for name, value in fields.items():
        ElementTree.SubElement(data, "Data", Name=name).text = value
    event = normalize({
        "_source_path": "data/fixture/windows_events.xml",
        "raw_text": ElementTree.tostring(root, encoding="unicode"),
    })
    return (Observation(ident, event.timestamp, event.source, event.host, event.event_id,
                        (event.image, event.target), (), (), []), windows_chain_fact(event))


def _chain(*, writer=r"C:\Program Files\Fixture Portal\portal.exe", configuration=_ARTIFACT,
           trigger="<LogonTrigger/>", mask="0x1010", effect_guid=_GUID, effect_host="facility.corp.example"):
    definition = ("<Task>" + f"<Triggers>{trigger}</Triggers>"
                  f"<Actions><Exec><Command>{configuration}</Command></Exec></Actions></Task>")
    return [
        _event("stage", 11, 10, Image=writer, TargetFilename=_ARTIFACT),
        _event("registration", 4698, 20, TaskContent=definition),
        _event("launch", 1, 30, Image=_ARTIFACT, ProcessGuid=_GUID, IntegrityLevel="High",
               ParentImage=r"C:\Windows\System32\taskeng.exe"),
        _event("effect", 10, 35, host=effect_host, SourceImage=_ARTIFACT, SourceProcessGuid=effect_guid,
               TargetImage=r"C:\Windows\System32\lsass.exe", GrantedAccess=mask),
    ]


def _marked(records):
    refine_windows_chains([(row, fact) for row, fact in records if fact is not None])
    return {row.ident: row.corroborated_signals[0][0] for row, _ in records if row.corroborated_signals}


class WindowsChainTests(unittest.TestCase):
    def test_exact_staged_path_and_native_process_effect(self):
        self.assertEqual(_marked(_chain()), {
            "stage": "TA0003", "registration": "TA0003", "launch": "TA0003", "effect": "TA0006",
        })

    def test_mismatched_identity_or_no_independent_effect_does_not_promote(self):
        controls = (
            _chain()[:-1],
            _chain(configuration=r"C:\Users\Public\different\sample.exe"),
            _chain(effect_guid=_OTHER_GUID),
            _chain(effect_host="facility.other.example"),
            _chain(mask="0x1000"),
            _chain(mask="-1"),
            _chain(trigger="<LogonTrigger><Enabled>false</Enabled></LogonTrigger>"),
        )
        for records in controls:
            self.assertEqual(_marked(records), {})

    def test_normal_installer_or_ambiguous_artifact_is_excluded(self):
        self.assertEqual(_marked(_chain(writer=r"C:\Windows\System32\msiexec.exe")), {})
        signature = _event("signature", 7, 31, Image=_ARTIFACT, ImageLoaded=_ARTIFACT,
                           ProcessGuid=_GUID, Signed="true", SignatureStatus="valid")
        self.assertEqual(_marked(_chain() + [signature]), {})
        overwrite = _event("other-file-write", 11, 25,
                           Image=r"C:\Program Files\Fixture Portal\portal.exe", TargetFilename=_ARTIFACT)
        self.assertEqual(_marked(_chain() + [overwrite]), {})


if __name__ == "__main__":
    unittest.main()

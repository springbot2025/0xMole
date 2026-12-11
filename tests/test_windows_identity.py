"""Inert endpoint events for the Windows identity correlation."""

import unittest
from xml.etree import ElementTree

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.windows_identity_context import refine_windows_identity, windows_identity_fact


_HOST = "fixture.endpoint.example"
_FILE = r"C:\Users\Public\fixture\lssas.exe"
_SHELL = r"C:\Windows\System32\cmd.exe"
_PARENT_GUID = "{11111111-1111-1111-1111-111111111111}"
_CHILD_GUID = "{22222222-2222-2222-2222-222222222222}"
_OTHER_GUID = "{33333333-3333-3333-3333-333333333333}"


def _event(ident, code, second, fields, *, host=_HOST):
    root = ElementTree.Element("Event")
    header = ElementTree.SubElement(root, "System")
    ElementTree.SubElement(header, "Provider", Name="Microsoft-Windows-Sysmon")
    ElementTree.SubElement(header, "Computer").text = host
    ElementTree.SubElement(header, "EventID").text = str(code)
    ElementTree.SubElement(header, "TimeCreated", SystemTime=f"2026-01-01T00:00:{second:02}Z")
    details = ElementTree.SubElement(root, "EventData")
    for key, value in fields.items():
        ElementTree.SubElement(details, "Data", Name=key).text = value
    event = normalize({"_source_path": "data/fixture/windows_sysmon.xml",
                       "raw_text": ElementTree.tostring(root, encoding="unicode")})
    row = Observation(ident, event.timestamp, event.source, event.host, event.event_id,
                      (event.image, event.target), (), (), [])
    return row, windows_identity_fact(event)


def _example(*, path=_FILE, writer=None, self_image=None):
    stage = {"Image": _SHELL, "ProcessGuid": _PARENT_GUID, "ProcessId": "4567", "TargetFilename": path}
    launch = {"Image": path, "ProcessGuid": _CHILD_GUID, "ProcessId": "4568",
              "ParentImage": _SHELL, "ParentProcessGuid": _PARENT_GUID, "ParentProcessId": "4567"}
    signature = {"Image": path, "ImageLoaded": path, "ProcessGuid": _CHILD_GUID, "Signed": "false"}
    return [_event("stage", 11, 10, stage | (writer or {})),
            _event("launch", 1, 20, launch),
            _event("self-image", 7, 21, signature | (self_image or {}))]


def _marked(records):
    refine_windows_identity([(row, fact) for row, fact in records if fact is not None])
    return {row.ident: row.corroborated_signals[0][0] for row, _ in records if row.corroborated_signals}


class WindowsIdentityTests(unittest.TestCase):
    def test_independent_stage_launch_and_unsigned_image(self):
        expected = dict.fromkeys(("stage", "launch", "self-image"), "TA0005")
        self.assertEqual(_marked(_example()), expected)
        self.assertEqual(_marked(_example(path=r"C:\Users\Public\fixture\lsass.exe")), expected)

    def test_exact_scope_and_self_image_are_required(self):
        wrong_host = _event("elsewhere", 7, 21, {"Image": _FILE, "ImageLoaded": _FILE,
                           "ProcessGuid": _CHILD_GUID, "Signed": "false"}, host="fixture.other.example")
        takeover = _event("other-write", 11, 11, {"Image": _SHELL, "ProcessGuid": _OTHER_GUID,
                          "ProcessId": "4567", "TargetFilename": _FILE})
        controls = (
            _example()[:-1],
            _example()[:-1] + [wrong_host],
            _example() + [takeover],
            _example(writer={"ProcessGuid": _OTHER_GUID}),
            _example(writer={"ProcessId": "7654"}),
            _example(writer={"TargetFilename": r"C:\Users\Public\different\lssas.exe"}),
            _example(self_image={"ProcessGuid": _OTHER_GUID}),
            _example(self_image={"ImageLoaded": r"C:\Windows\System32\ntdll.dll"}),
            _example(self_image={"Signed": "true", "SignatureStatus": "Valid"}),
        )
        for case, records in enumerate(controls):
            with self.subTest(case=case):
                self.assertEqual(_marked(records), {})

    def test_ordinary_tool_names_and_native_locations_do_not_match(self):
        for path in (r"C:\Users\Public\fixture\sc.exe", r"C:\Users\Public\fixture\fixtureapp.exe",
                     r"C:\Windows\System32\lsass.exe"):
            with self.subTest(path=path):
                self.assertEqual(_marked(_example(path=path)), {})

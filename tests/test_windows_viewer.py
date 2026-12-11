"""Passive fixtures for the help viewer evidence correlation."""

import unittest
from xml.etree import ElementTree

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.windows_viewer_context import refine_windows_viewer, windows_viewer_fact


_VIEWER = r"C:\Windows\hh.exe"
_SHELL = r"C:\Windows\System32\cmd.exe"
_VIEWER_GUID = "{11111111-1111-1111-1111-111111111111}"
_CHILD_GUID = "{22222222-2222-2222-2222-222222222222}"
_SYSTEM_PLACEHOLDER = r"C:\Windows\System32\fixture-absent.exe"
_TEMP_PLACEHOLDER = r"%%temp%%\fixture-preview.exe"


def _record(ident, second, *, host="fixture.example.test", **fields):
    root = ElementTree.Element("Event")
    system = ElementTree.SubElement(root, "System")
    ElementTree.SubElement(system, "Provider", Name="Microsoft-Windows-Sysmon")
    ElementTree.SubElement(system, "EventID").text = "1"
    ElementTree.SubElement(system, "Computer").text = host
    ElementTree.SubElement(system, "TimeCreated", SystemTime=f"2026-11-10T14:00:{second:02}Z")
    data = ElementTree.SubElement(root, "EventData")
    for key, value in fields.items():
        ElementTree.SubElement(data, "Data", Name=key).text = value
    event = normalize({"_source_path": "data/fixture/events.xml",
                       "raw_text": ElementTree.tostring(root, encoding="unicode")})
    row = Observation(ident, event.timestamp, event.source, event.host, "process",
                      (event.image, event.target), (), (), [])
    return row, windows_viewer_fact(event)


def _open(document=r"C:\Users\fixture\Downloads\Example Help.chm"):
    return _record("viewer", 4, Image=_VIEWER, ProcessGuid=_VIEWER_GUID,
                   CommandLine=f'"{_VIEWER}" {document}')


def _child(parent_guid=_VIEWER_GUID, target=_TEMP_PLACEHOLDER, *,
           host="fixture.example.test", logged_operation="copy"):
    # The referenced executables are fictional. The command field is parsed
    # solely as logged text; no fixture invokes a shell or opens a document.
    command = (f'"{_SHELL}" /c {logged_operation} /y "{_SYSTEM_PLACEHOLDER}" '
               f'"{_TEMP_PLACEHOLDER}" > nul && "{target}"')
    return _record("child", 5, host=host, Image=_SHELL, ProcessGuid=_CHILD_GUID,
                   ParentProcessGuid=parent_guid, ParentImage=_VIEWER, CommandLine=command)


def _selected(records):
    refine_windows_viewer([(row, fact) for row, fact in records if fact is not None])
    return {row.ident for row, _ in records if row.corroborated_signals}


class WindowsViewerTests(unittest.TestCase):
    def test_exact_native_child_with_same_observed_temporary_operand(self):
        self.assertEqual(_selected([_open(), _child()]), {"viewer", "child"})

    def test_ordinary_viewer_or_mismatched_process_does_not_qualify(self):
        cases = (
            [_open()],
            [_open(r"C:\Windows\Help\Standard Help.chm"), _child()],
            [_open(), _child(parent_guid="{33333333-3333-3333-3333-333333333333}")],
            [_open(), _child(host="other.example.test")],
            [_open(), _child(target=r"%%temp%%\different-preview.exe")],
            [_open(), _child(logged_operation="echo copy")],
        )
        for records in cases:
            self.assertEqual(_selected(records), set())


if __name__ == "__main__":
    unittest.main()

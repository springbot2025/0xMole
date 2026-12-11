"""Offline regression fixtures for Windows evidence and correlation boundaries."""

import unittest
from xml.etree import ElementTree

from oxmole.detection import Observation, detect
from oxmole.event import normalize
from oxmole.windows_evidence_context import (
    MemoryFact,
    refine_memory,
    task_payload_risky,
)
from oxmole.windows_execution_context import (
    refine_windows_execution,
    windows_execution_fact,
)


def windows_record(ident, event_id, second, provider, channel, **fields):
    root = ElementTree.Element("Event")
    system = ElementTree.SubElement(root, "System")
    ElementTree.SubElement(system, "Provider", Name=provider)
    ElementTree.SubElement(system, "Channel").text = channel
    ElementTree.SubElement(system, "EventID").text = str(event_id)
    ElementTree.SubElement(system, "Computer").text = "fixture.example.test"
    ElementTree.SubElement(system, "TimeCreated", SystemTime=f"2026-07-12T07:00:{second:02}Z")
    data = ElementTree.SubElement(root, "EventData")
    for key, value in fields.items():
        ElementTree.SubElement(data, "Data", Name=key).text = value
    return ident, {
        "_source_path": "data/fixture/windows_events.xml",
        "raw_text": ElementTree.tostring(root, encoding="unicode"),
    }


def exact_execution_ids(logs):
    facts = []
    for ident, raw in logs:
        event = normalize(raw)
        if fact := windows_execution_fact(event):
            row = Observation(ident, event.timestamp, event.source, event.host,
                              event.event_id, (event.image, event.target), (), (), [])
            facts.append((row, fact))
    refine_windows_execution(facts)
    return {row.ident for row, _ in facts if row.corroborated_signals}


class WindowsEvidenceTests(unittest.TestCase):
    def test_normal_task_schema_url_is_not_an_exec_payload(self):
        task = (
            '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
            '<Actions><Exec><Command>C:\\Windows\\System32\\notepad.exe</Command>'
            '</Exec></Actions></Task>'
        )
        record = windows_record(
            "scheduled-inventory", 4698, 4, "Microsoft-Windows-Security-Auditing", "Security",
            TaskName=r"\Vendor\Reminder", TaskContent=task,
        )
        self.assertFalse(task_payload_risky(normalize(record[1])))
        self.assertEqual(detect([record])["physical_id_set"], [])

    def test_memory_nearby_records_cannot_cross_host_or_guid(self):
        image = r"c:\windows\system32\taskmgr.exe"
        identity = "11111111-1111-1111-1111-111111111111"
        for host, guid in (
            ("fixture", "22222222-2222-2222-2222-222222222222"),
            ("another-fixture", identity),
        ):
            with self.subTest(host=host, guid=guid):
                dump = Observation("dump", 8.0, "windows", "fixture", "file",
                                   (image, ""), (("pid", "fixture", "624"),), (), [])
                read = Observation("access", 8.0, "windows", host, "10",
                                   (image, ""), (("pid", host, "624"),), (), [])
                refine_memory([
                    (dump, MemoryFact("dump", identity, image)),
                    (read, MemoryFact("access", guid, image)),
                ])
                self.assertEqual(dump.signals, [])
                self.assertEqual(read.signals, [])

    def test_observed_memory_read_and_dump_corroborate_process_start(self):
        provider = "Microsoft-Windows-Sysmon"
        channel = "Microsoft-Windows-Sysmon/Operational"
        image = r"C:\Windows\System32\taskmgr.exe"
        guid = "{11111111-1111-1111-1111-111111111111}"
        records = [
            windows_record("launch", 1, 4, provider, channel,
                           Image=image, ProcessGuid=guid, ProcessId="624"),
            windows_record("access", 10, 7, provider, channel,
                           SourceImage=image, SourceProcessGuid=guid, SourceProcessId="624",
                           TargetImage=r"C:\Windows\System32\lsass.exe", GrantedAccess="0x10"),
            windows_record("dump", 11, 8, provider, channel,
                           Image=image, ProcessGuid=guid, ProcessId="624",
                           TargetFilename=r"C:\fixture\lsass.dmp"),
        ]
        result = detect(records)
        self.assertEqual(set(result["physical_id_set"]), {"launch", "access", "dump"})
        self.assertIn("access", result["ta_physical_ids"]["TA0006"])

    def test_stylesheet_needs_remote_format_and_exact_nonhelper_child(self):
        provider = "Microsoft-Windows-Sysmon"
        channel = "Microsoft-Windows-Sysmon/Operational"
        image = r"C:\Windows\System32\wbem\wmic.exe"
        launch_guid = "{11111111-1111-1111-1111-111111111111}"
        child_guid = "{22222222-2222-2222-2222-222222222222}"

        def launch(stylesheet):
            return windows_record(
                "launch", 1, 4, provider, channel, Image=image, ProcessGuid=launch_guid,
                ProcessId="624", CommandLine=f'fixture-only /format:"{stylesheet}"',
            )

        def child(parent, name):
            return windows_record(
                "child", 1, 5, provider, channel, Image=name,
                ProcessGuid=child_guid, ParentImage=image, ParentProcessGuid=parent,
                ProcessId="819",
            )

        remote = launch("https://report.example.test/style.xsl")
        local = launch(r"C:\fixture\style.xsl")
        valid = child(launch_guid, r"C:\fixture\viewer.exe")
        unrelated = child("{33333333-3333-3333-3333-333333333333}", r"C:\fixture\viewer.exe")
        helper = child(launch_guid, r"C:\Windows\System32\conhost.exe")
        self.assertEqual(exact_execution_ids([remote, valid]), {"launch", "child"})
        for records in ([local, valid], [remote, unrelated], [remote, helper], [remote]):
            self.assertEqual(exact_execution_ids(records), set())

    def test_logon_script_requires_observed_transient_value_and_same_writer(self):
        provider = "Microsoft-Windows-Sysmon"
        channel = "Microsoft-Windows-Sysmon/Operational"
        image = r"C:\Windows\System32\reg.exe"
        launch_guid = "{11111111-1111-1111-1111-111111111111}"
        transient = r"C:\Users\fixture\AppData\Local\Temp\audit.bat"
        managed = r"\\corp.example.test\SYSVOL\scripts\approved.bat"

        def launch(script):
            # Inert fixture text, with no executable registry-operation syntax.
            command = rf"fixture-only add HKCU\Environment UserInitMprLogonScript {script}"
            return windows_record(
                "launch", 1, 4, provider, channel, Image=image,
                ProcessGuid=launch_guid, ProcessId="624", CommandLine=command,
            )

        def write(script, guid=launch_guid, event_type="SetValue"):
            return windows_record(
                "write", 13, 5, provider, channel, Image=image, ProcessGuid=guid,
                ProcessId="624", EventType=event_type, Details=script,
                TargetObject=r"HKU\S-1-5-21-11-22-33-1001\Environment\UserInitMprLogonScript",
            )

        self.assertEqual(exact_execution_ids([launch(transient), write(transient)]),
                         {"launch", "write"})
        controls = (
            [launch(managed), write(managed)],
            [launch(transient), write(transient, "{22222222-2222-2222-2222-222222222222}")],
            [launch(transient), write(transient, event_type="DeleteValue")],
            [launch(transient)],
        )
        for records in controls:
            self.assertEqual(exact_execution_ids(records), set())


if __name__ == "__main__":
    unittest.main()

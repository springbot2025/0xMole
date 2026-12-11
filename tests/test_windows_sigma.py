"""Pinned Sigma field semantics, narrower Windows behavior checks, and final output."""

import contextlib
import io
import json
import unittest
from xml.etree import ElementTree as ET

from oxmole.detection import collect, predict
from oxmole.event import normalize
from oxmole.windows_sigma import (
    MAX_PER_HOST_RULE,
    WindowsSigmaCollector,
    _corpus,
    match_event,
)

SYS = "Microsoft-Windows-Sysmon"
SEC = "Microsoft-Windows-Security-Auditing"
PS = "Microsoft-Windows-PowerShell"
BIN = "C:\\Windows\\System32\\"
TEMP = "C:\\Windows\\Temp\\"
SYSREG = "HKLM\\SYSTEM\\CurrentControlSet\\"
SOFTWARE = "HKLM\\SOFTWARE\\Microsoft\\"
ZERO = "DWORD (0x00000000)"
TWO = "DWORD (0x00000002)"
AUDIT_ID = "{0CCE923F-69AE-11D9-BED3-505054503030}"


def record(code, fields, *, provider=SYS, channel=None):
    root = ET.Element("Event")
    meta = ET.SubElement(root, "System")
    ET.SubElement(meta, "EventID").text = str(code)
    ET.SubElement(meta, "Provider", Name=provider)
    ET.SubElement(meta, "TimeCreated", SystemTime="2025-01-12T09:32:01Z")
    ET.SubElement(meta, "Computer").text = "station.branch.local"
    ET.SubElement(meta, "Channel").text = channel or (
        "Security" if provider == SEC else provider + "/Operational"
    )
    data = ET.SubElement(root, "EventData")
    for k, v in fields.items():
        ET.SubElement(data, "Data", Name=k).text = v
    return {
        "_source_path": "data/sensor/windows_event.xml",
        "raw_text": ET.tostring(root, encoding="unicode"),
    }


def examples():
    return {
        "audit-state": (
            4719,
            SEC,
            {"SubcategoryGuid": AUDIT_ID, "AuditPolicyChanges": "%%8448"},
            {"AuditPolicyChanges": "%%8449"},
        ),
        "lsass-access": (
            10,
            SYS,
            {
                "SourceImage": BIN + "rundll32.exe",
                "TargetImage": BIN + "lsass.exe",
                "CallTrace": BIN + "comsvcs.dll+abcd",
                "GrantedAccess": "0x1410",
            },
            {"GrantedAccess": "0x1000"},
        ),
        "lsass-file": (
            11,
            SYS,
            {"Image": BIN + "taskmgr.exe", "TargetFilename": r"C:\Users\ops\AppData\Local\Temp\lsass.DMP"},
            {"TargetFilename": r"C:\Users\ops\AppData\Local\Temp\other.DMP"},
        ),
        "directory-db": (
            11,
            SYS,
            {"Image": BIN + "cmd.exe", "TargetFilename": TEMP + "evidence\\ntds.dit"},
            {"TargetFilename": r"C:\Windows\NTDS\ntds.dit"},
        ),
        "rdp-control": (
            1,
            SYS,
            {
                "Image": BIN + "mstsc.exe",
                "CommandLine": "mstsc /v:workstation.local /shadow:7 /control /noconsentprompt",
            },
            {"CommandLine": "mstsc /v:workstation.local /shadow:7 /control"},
        ),
        "recovery-setting": (
            1,
            SYS,
            {"Image": BIN + "bcdedit.exe", "CommandLine": "bcdedit /set {current} recoveryenabled no"},
            {"CommandLine": "bcdedit /enum"},
        ),
        "trace-session": (
            1,
            SYS,
            {"Image": BIN + "logman.exe", "CommandLine": 'logman stop "Sysmon Trace" -ets'},
            {"CommandLine": 'logman query "Sysmon Trace" -ets'},
        ),
        "shadow-script": (
            4104,
            PS,
            {"ScriptBlockText": "Get-CimInstance Win32_ShadowCopy | Remove-CimInstance"},
            {"ScriptBlockText": "Get-CimInstance Win32_ShadowCopy | Remove-CimInstance -WhatIf"},
        ),
        "antivirus-filter": (
            13,
            SYS,
            {
                "TargetObject": SYSREG + r"Control\FilterManager\FltmgrDevDriveAllowAntivirusFilter",
                "Details": ZERO,
            },
            {"Details": "DWORD (0x00000001)"},
        ),
        "dsrm-logon": (
            13,
            SYS,
            {"TargetObject": SYSREG + r"Control\Lsa\DsrmAdminLogonBehavior", "Details": TWO},
            {"Details": ZERO},
        ),
        "eventlog-path": (
            13,
            SYS,
            {"TargetObject": SYSREG + r"Services\EventLog\Security\File", "Details": TEMP + "rotate.evtx"},
            {"Details": r"C:\Windows\System32\winevt\Logs\Security.evtx"},
        ),
        "hidden-task": (
            13,
            SYS,
            {
                "TargetObject": SOFTWARE + r"Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Service\Index",
                "Details": ZERO,
            },
            {"TargetObject": SOFTWARE + r"Windows NT\CurrentVersion\Schedule\TaskCache\Tree\IndexExample\Id"},
        ),
        "netsh-helper": (
            13,
            SYS,
            {"TargetObject": SOFTWARE + r"NetSh\ext", "Details": TEMP + "helper.dll"},
            {"Details": BIN + "helper.dll"},
        ),
        "powershell-audit": (
            13,
            SYS,
            {
                "TargetObject": SOFTWARE + r"Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging",
                "Details": ZERO,
            },
            {"TargetObject": SOFTWARE + r"Windows\PowerShell\EnableScripts"},
        ),
    }


class WindowsSigmaTests(unittest.TestCase):
    def test_every_included_rule_has_a_literal_positive_and_operation_negative(self):
        self.assertEqual(set(examples()), {r["key"] for rules in _corpus().values() for r in rules})
        for key, (code, provider, fields, change) in examples().items():
            with self.subTest(rule=key):
                event = normalize(record(code, fields, provider=provider))
                self.assertEqual([r["key"] for r in match_event(event)], [key])
                self.assertFalse(match_event(normalize(record(code, fields | change, provider=provider))))
                self.assertFalse(match_event(normalize(record(code, fields, provider="Untrusted"))))
                self.assertFalse(
                    match_event(normalize(record(code, fields, provider=provider, channel="Application")))
                )

    def test_guards_refuse_missing_fields_wrong_actions_and_ambiguous_operands(self):
        changes = {
            "audit-state": [{"AuditPolicyChanges": "%%8448 %%8449"}, {"SubcategoryGuid": "{INVALID}"}],
            "lsass-access": [
                {"CallTrace": BIN + "notcomsvcs.dll+5"},
                {"GrantedAccess": "-1"},
                {"SourceImage": TEMP + "rundll32.exe"},
            ],
            "rdp-control": [
                {"Image": TEMP + "mstsc.exe"},
                {"CommandLine": "echo mstsc /control /noconsentprompt /shadow:1 /v:host"},
            ],
            "lsass-file": [{"TargetFilename": r"C:\Users\ops\AppData\Local\Temp\..\Temp\lsass.DMP"}],
            "directory-db": [{"TargetFilename": r"C:\Users\Public\..\safe\ntds.dit"}],
            "shadow-script": [
                {"MessageNumber": "2", "MessageTotal": "2"},
                {"ScriptBlockText": "# Get-CimInstance Win32_ShadowCopy | Remove-CimInstance"},
            ],
            "dsrm-logon": [{"Details": ""}, {"Details": "DWORD (0x00000001)"}, {"EventType": "DeleteValue"}],
            "trace-session": [{"CommandLine": 'logman stop "Daily performance counters" -ets'}],
        }
        for key, variants in changes.items():
            code, p, fields, _ = examples()[key]
            for changeset in variants:
                with self.subTest(rule=key, change=changeset):
                    self.assertFalse(match_event(normalize(record(code, fields | changeset, provider=p))))
        code, p, fields, _ = examples()["rdp-control"]
        for remote in [
            "station",
            "station.branch.local",
            "localhost",
            "127.0.0.1",
            "workstation.local /help",
        ]:
            detail = fields["CommandLine"].replace("workstation.local", remote)
            self.assertFalse(
                match_event(normalize(record(code, fields | {"CommandLine": detail}, provider=p)))
            )

    def test_repeated_matches_preserve_earlier_evidence_at_the_memory_bound(self):
        code, p, fields, _ = examples()["audit-state"]
        normalized = normalize(record(code, fields, provider=p))
        collector = WindowsSigmaCollector()
        for i in range(MAX_PER_HOST_RULE + 1):
            collector.feed(str(i), normalized)
        rows = []
        with contextlib.redirect_stderr(io.StringIO()):
            collector.apply(rows)
        self.assertEqual(len(rows), MAX_PER_HOST_RULE)
        self.assertEqual(rows[0].ident, "0")

    def test_ecar_only_exposes_equivalent_typed_windows_fields(self):
        def ecar(obj, op, props):
            return normalize(
                {
                    "_source_path": "data/station/ecar.json",
                    "id": "synthetic",
                    "hostname": "station.lab",
                    "timestamp_ms": 1736678110000,
                    "object": obj,
                    "action": op,
                    "properties": props,
                }
            )

        props = {"image_path": BIN + "cmd.exe", "file_path": TEMP + "ntds.dit"}
        self.assertEqual([r["key"] for r in match_event(ecar("FILE", "CREATE", props))], ["directory-db"])
        for action in ("READ", "WRITE", "DELETE"):
            self.assertFalse(match_event(ecar("FILE", action, props)))
        self.assertFalse(match_event(ecar("FILE", "CREATE", props | {"image_path": "/usr/bin/cmd.exe"})))
        script = {
            "image_path": BIN + "powershell.exe",
            "scriptblocktext": examples()["shadow-script"][2]["ScriptBlockText"],
        }
        self.assertFalse(match_event(ecar("PROCESS", "CREATE", script)))
        proc = {
            "image_path": BIN + "bcdedit.exe",
            "command_line": examples()["recovery-setting"][2]["CommandLine"],
        }
        self.assertTrue(match_event(ecar("PROCESS", "CREATE", proc)))
        self.assertFalse(match_event(ecar("PROCESS", "TERMINATE", proc)))
        reg = {
            "image_path": BIN + "reg.exe",
            "registry_key": examples()["dsrm-logon"][2]["TargetObject"],
            "registry_value": TWO,
        }
        self.assertTrue(match_event(ecar("REGISTRY", "MODIFY", reg)))
        self.assertFalse(match_event(ecar("REGISTRY", "READ", reg)))

    def test_normal_entry_point_preserves_author_and_provider_identity(self):
        fields = examples()["audit-state"][2]
        records = [
            ("native-fact", record(4719, fields, provider=SEC)),
            ("normal", record(4719, fields | {"AuditPolicyChanges": "%%8449"}, provider=SEC)),
        ]
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream):
            rows = collect(records)
            pred = predict(rows)
        self.assertIn("native-fact", pred["ta_physical_ids"]["TA0112"])
        self.assertEqual(
            [json.loads(s)["physical_ids"] for s in stream.getvalue().splitlines()], [["native-fact"]]
        )
        source = json.loads(stream.getvalue())
        self.assertEqual(source["author"], "Nasreddine Bencherchali (Nextron Systems)")
        self.assertTrue(source["source"].startswith("https://github.com/SigmaHQ/sigma/blob/"))
        self.assertEqual(source["license"], "DRL-1.1")


if __name__ == "__main__":
    unittest.main()

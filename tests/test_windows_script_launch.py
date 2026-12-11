import base64
from dataclasses import replace
import unittest

if __package__ == "scripts":
    from .test_windows_sigma import record
else:
    from test_windows_sigma import record
from oxmole.detection import Observation, Timeline, collect
from oxmole.event import normalize
from oxmole.windows_script_launch import script_operand


POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WINRM = r"C:\Windows\System32\wsmprovhost.exe"
SCRIPT = r"C:\Users\admin\jobs\collect.ps1"
TOOL = r"C:\Users\admin\jobs\mail-export.exe"
OUTPUT = r"C:\Windows\Temp\messages-034.zip"
USER = r"NT AUTHORITY\SYSTEM"


def guid(n):
    return "{12345678-9012-4321-9876-%012d}" % n


def extraction_events():
    return [
        (1, dict(Image=POWERSHELL, ParentImage=WINRM, ProcessGuid=guid(2), ProcessId="20",
                 ParentProcessGuid=guid(1), ParentProcessId="10", User=USER,
                 CommandLine='powershell -File "' + SCRIPT + '"')),
        (1, dict(Image=TOOL, CommandLine='"' + TOOL + '" --extract', ProcessGuid=guid(3), ProcessId="30",
                 ParentImage=POWERSHELL, ParentProcessGuid=guid(2), ParentProcessId="20",
                 User=USER, IntegrityLevel="System", Company="-")),
        (11, dict(Image=TOOL, ProcessGuid=guid(3), ProcessId="30", User=USER, TargetFilename=OUTPUT)),
    ]


def attributed(entries):
    rows = collect((str(i), record(eid, fields)) for i,(eid,fields) in enumerate(entries))
    return {r.ident:t for r in rows for t,_,reason in r.corroborated_signals
            if reason in {"literal-script-with-independently-supported-child-action",
                          "remote-mail-extraction-produced-temporary-archive"}}


class WindowsScriptLaunchTests(unittest.TestCase):
    def test_literal_script_invocation_is_distinct_from_a_string_or_a_statement_with_side_effects(self):
        def operand(body):
            encoded = base64.b64encode(body.encode("utf-16le")).decode("ascii")
            raw = record(1, {"Image": POWERSHELL, "CommandLine": "powershell -EncodedCommand " + encoded})
            return script_operand(normalize(raw),raw)
        for body in (SCRIPT, "& '" + SCRIPT + "'", '& "' + SCRIPT + '"'):
            with self.subTest(body=body):
                self.assertEqual(operand(body), SCRIPT.lower())
        for body in ("'" + SCRIPT + "'", 'Write-Output "' + SCRIPT + '"', SCRIPT + " ; echo done",
                     r"C:\Program Files\Inventory\collect.ps1", "'other.ps1'", r"C:\Users\$name\task.ps1"):
            with self.subTest(body=body):
                self.assertEqual(operand(body), "")

    def test_remote_script_links_only_to_an_independently_observed_extraction_effect(self):
        self.assertEqual(attributed(extraction_events()), {"0":"", "1":"TA0009"})
        for index, fields in (
            (0, {"ParentImage":r"C:\Users\admin\wsmprovhost.exe"}), (0, {"ParentProcessGuid":""}),
            (1, {"ParentProcessGuid":guid(8)}), (1, {"ParentProcessId":"620"}), (1, {"User":"Alice"}),
            (1, {"ParentImage":r"C:\Temp\powershell.exe"}), (1, {"Company":"Example Backup Co"}),
            (1, {"IntegrityLevel":"Medium"}), (1, {"CommandLine":'"' + TOOL + '" --help'}),
            (2, {"ProcessGuid":guid(9)}), (2, {"ProcessId":"31"}), (2, {"TargetFilename":r"C:\Backup\output.zip"}),
        ):
            with self.subTest(fields=fields):
                events=extraction_events()
                events[index][1].update(fields)
                self.assertEqual(attributed(events), {})
        self.assertEqual(attributed(extraction_events()[:2]), {})
        self.assertEqual(attributed(extraction_events()+extraction_events()[2:]), {})

    def test_pid_neighborhoods_use_the_right_guid_for_both_relationship_directions(self):
        def row(ident, pid, own, parent=None):
            keys=(("pid","host",pid),) + ((("guid","host",own),) if own else ())
            parents=(("pid","host","40"),("guid","host",parent)) if parent else ()
            return Observation(ident,100,"windows","host","process",("program.exe",""),keys,parents,[])
        records=[row("original","40","a"), row("second","40","b"), row("child","77","c","a"),
                 row("other-child","88","d","b"), row("legacy","40","")]
        timeline=Timeline(records)
        key=("pid","host","40")
        self.assertEqual(timeline.near(records[0],key),[0,4])
        self.assertEqual(timeline.near(records[0],key,child=True),[2])
        self.assertEqual(timeline.near(records[2],key,parent_key=True),[0,4])
        self.assertEqual(timeline.near(records[4],key),[0,1,4])
        self.assertTrue(timeline._compatible_pid(replace(records[0],source="ecar"),1))

if __name__ == "__main__":
    unittest.main()

import unittest
from types import SimpleNamespace

from oxmole.windows_certificate_context import certificate_fact, refine_certificates


# Passive script-block text. The test never invokes a shell or opens a store.
PLAN = r'''$inventory = get-childitem cert:\localmachine -recurse
foreach ($entry in $inventory)
{
    $leaf = [system.io.path]::getrandomfilename()
    $path = "$env:userprofile\downloads\$leaf.pfx"
    export-pfxcertificate -cert $entry -filepath $path -fixture
}'''
GUID = "{11111111-2222-3333-4444-555555555555}"
IMAGE = r"c:\windows\system32\windowspowershell\v1.0\powershell.exe"
TARGET = r"c:\users\alice\downloads\abcdefgh.abc.pfx"


def raw(event_id, stamp, **changes):
    fields = dict(provider="microsoft-windows-powershell" if event_id == "4104" else "microsoft-windows-sysmon",
                  computer="alpha.example", executionprocessid="377", messagenumber="1", messagetotal="1",
                  user=r"acme\alice", integritylevel="high")
    fields.update(changes.pop("fields", {}))
    event = dict(source="windows", event_id=event_id, timestamp=stamp, fields=fields, image=IMAGE,
                 target=TARGET, pid="377", process_guid=GUID, command=PLAN)
    return SimpleNamespace(**(event | changes))


def observed(**changes):
    records = dict(start=raw("1", 1), script=raw("4104", 100), file=raw("11", 100.054))
    records.update(changes)
    pairs = [(SimpleNamespace(timestamp=event.timestamp, ident=ident, corroborated_signals=[]), fact)
             for ident, event in records.items() if event is not None and (fact := certificate_fact(event))]
    refine_certificates(pairs)
    return {row.ident: row.corroborated_signals[0][0] for row, _ in pairs if row.corroborated_signals}


class WindowsCertificateContext(unittest.TestCase):
    def test_source_script_and_output_are_distinct_records(self):
        self.assertEqual(observed(), {"script": "TA0006", "file": "TA0006"})
        self.assertEqual(observed(exit=raw("5", 100.1)), {"script": "TA0006", "file": "TA0006"})
        self.assertEqual(observed(file=raw("11", 100)), {"script": "TA0006", "file": "TA0006"})

    def test_scope_lifetime_and_actual_output(self):
        for variant in (
            {"start": None}, {"file": None}, {"script": None},
            {"before": raw("5", 99)}, {"reuse": raw("1", 100.01)},
            {"duplicate_launch": raw("1", 1)},
            {"concurrent": raw("4104", 100.001)},
            {"file": raw("11", 99.9999)}, {"file": raw("11", 103.01)},
            {"file": raw("11", 100.01, target=TARGET.replace("alice", "bob"))},
            {"file": raw("11", 100.01, target=TARGET.replace("downloads", "desktop"))},
            {"file": raw("11", 100.01, process_guid=GUID.replace("2222", "2322"))},
            {"file": raw("11", 100.01, image=r"c:\other\powershell.exe")},
            {"file": raw("11", 100.01, fields={"computer": "alpha.other.example"})},
            {"file": raw("11", 100.01, fields={"provider": "other"})},
            {"file": raw("11", 100.01, process_guid=GUID[:-1])},
            {"file": raw("11", 100.01, target=TARGET.replace("abcdefgh.abc", "cert-backup"))},
            {"start": raw("1", -1800)}, {"start": raw("1", 1, fields={"integritylevel": "medium"})},
            {"script": raw("4104", 100, fields={"messagetotal": "2"})},
            {"script": raw("4104", 100, fields={"executionprocessid": "378"})},
        ):
            with self.subTest(changed=tuple(variant)):
                self.assertEqual(observed(**variant), {})

    def test_variable_flow_and_admin_backups(self):
        statements = PLAN.splitlines()
        for script in (
            PLAN.replace("localmachine", "currentuser"),
            PLAN.replace(" -recurse", ""),
            PLAN.replace("localmachine", r"localmachine\my\010203"),
            PLAN.replace("-cert $entry", "-cert $another"),
            PLAN.replace("-filepath $path", "-filepath $other"),
            PLAN.replace("$leaf.pfx", "monthly-backup.pfx"),
            PLAN.replace("$env:userprofile", r"c:\backup"),
            PLAN.replace("    export", "    $path = 'elsewhere'\n    export"),
            PLAN.replace("    export", "    $entry = 'other'\n    export"),
            "\n".join(statements[:3] + [statements[4], statements[3]] + statements[5:]),
            "<#\n" + PLAN + "\n#>", '@"\n' + PLAN + '\n"@',
        ):
            with self.subTest(script=script):
                self.assertEqual(observed(script=raw("4104", 100, command=script)), {})


if __name__ == "__main__":
    unittest.main()

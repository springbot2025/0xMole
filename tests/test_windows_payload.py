"""Boundary cases for attribution of observed Windows code writes and loads."""

import unittest
from dataclasses import replace

from oxmole.detection import Observation
from oxmole.event import Event
from oxmole.windows_payload_context import refine_windows_payloads, windows_payload_fact


ROOT = r"c:\users\public\a\fixture.exe"
CHILD = r"c:\users\public\b\program.exe"
PLUGIN = r"c:\users\public\b\codec.dll"
HOST = "station.primary.example"
GUID = tuple(f"{n:08x}-aaaa-bbbb-cccc-000000000001" for n in range(5))


def record(label, code, second, n, image, **fields):
    guid = GUID[n]
    event = Event("windows", "", "", HOST, "", image, fields.pop("parentimage", ""), "",
                  str(code), "", "", second, "", "", str(200 + n), fields.pop("parentpid", ""),
                  guid, fields.pop("parentguid", ""), fields.pop("target", ""),
                  {"computer": HOST, "provider": "microsoft-windows-sysmon", **fields})
    row = Observation(label, second, "windows", HOST, "", ("", ""), (), (), [])
    return row, event


def samples():
    return [
        record("root", 1, 1, 1, ROOT, hashes="sha256=" + "a" * 64),
        record("root-signature", 7, 2, 1, ROOT, imageloaded=ROOT, signed="false", hashes="sha256=" + "a" * 64),
        record("stage", 11, 3, 1, ROOT, target=CHILD),
        record("child", 1, 4, 2, CHILD, parentpid="201", hashes="sha256=" + "b" * 64),
        record("access", 10, 4.2, 1, ROOT, target=CHILD, targetprocessguid=GUID[2], targetprocessid="202"),
        record("child-sig", 7, 5, 2, CHILD, imageloaded=CHILD, signed="false", hashes="sha256=" + "b" * 64),
        record("module-write", 11, 6, 2, CHILD, target=PLUGIN),
        record("relaunch", 1, 7, 3, CHILD, parentguid=GUID[2], parentpid="202",
               parentimage=CHILD, hashes="sha256=" + "b" * 64),
        record("relaunch-sig", 7, 8, 3, CHILD, imageloaded=CHILD, signed="false", hashes="sha256=" + "b" * 64),
        record("module-load", 7, 9, 3, CHILD, imageloaded=PLUGIN, signed="false", hashes="sha256=" + "c" * 64),
    ]


def marked(records, *, seed=True):
    if seed:
        records[0][0].corroborated_signals.append(("TA0005", 89, "verified-root-evidence"))
    facts = [(row, fact) for row, event in records if (fact := windows_payload_fact(event))]
    refine_windows_payloads(facts)
    return {row.ident for row, _ in records if any(tactic == "TA0002" for tactic, _, _ in row.corroborated_signals)}


class WindowsPayloadTests(unittest.TestCase):
    def test_supported_typed_edges_only(self):
        rows = samples()
        rows += [record("unloaded-file", 11, 6, 2, CHILD, target=PLUGIN + ".dll"),
                 record("unwritten-module", 7, 9, 3, CHILD, imageloaded=PLUGIN + ".pyd",
                        signed="false", hashes="sha256=" + "d" * 64)]
        self.assertEqual(marked(rows), {"stage", "child", "access", "child-sig", "module-write",
                                       "relaunch", "relaunch-sig", "module-load"})
        self.assertEqual(marked(samples(), seed=False), set())

    def test_missing_parent_guid_requires_independent_matching_process_access(self):
        for field, value in (("targetprocessguid", GUID[4]), ("targetprocessid", "203"),
                             ("computer", "station.other.example"), ("provider", "other")):
            with self.subTest(field=field):
                rows = samples()
                rows[4][1].fields[field] = value
                self.assertEqual(marked(rows), set())
        rows = samples()
        rows[3] = rows[3][0], replace(rows[3][1], parent_guid=GUID[4])
        self.assertEqual(marked(rows), set())

    def test_conflicting_hash_rewrites_deletions_and_lifetime(self):
        for extra in [record("rewrite", 11, 3.5, 4, ROOT, target=CHILD),
                      record("deletion", 23, 3.5, 1, ROOT, target=CHILD),
                      record("parent-exited", 5, 3.5, 1, ROOT)]:
            self.assertEqual(marked(samples() + [extra]), set())
        for index, field, value in [(1, "signed", "true"), (5, "hashes", "sha256=" + "d" * 64),
                                    (5, "signed", "true"), (5, "computer", "station.other.example")]:
            rows = samples()
            rows[index][1].fields[field] = value
            self.assertEqual(marked(rows), set())
        rows = samples()
        rows[9][1].fields["signed"] = "true"
        self.assertFalse({"module-load", "module-write"} & marked(rows))
        for extra in [record("overwritten", 11, 8.5, 4, ROOT, target=PLUGIN),
                      record("deleted", 26, 8.5, 4, ROOT, target=PLUGIN),
                      record("process-exit", 5, 8.5, 3, CHILD)]:
            self.assertFalse({"module-load", "module-write"} & marked(samples() + [extra]))

    def test_hash_identical_relaunch_requires_same_artifact_version(self):
        rows = samples()
        for index in (7, 8):
            rows[index][1].fields["hashes"] = "sha256=" + "d" * 64
        expected = {"stage", "child", "access", "child-sig"}
        self.assertEqual(marked(rows), expected)
        self.assertEqual(marked(samples() + [record("replace", 11, 6.5, 4, ROOT, target=CHILD)]), expected)

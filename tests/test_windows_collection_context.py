"""End-to-end checks for attribution of a Windows file transfer and archive."""

import unittest
from xml.etree import ElementTree as ET

from oxmole.detection import collect, predict

HOST = "workstation.branch.example"
SENSOR = "data/sensor-a/endpoints/windows.xml"
BASE = r"C:\Users\Ava\AppData\Local\Temp\casework"
STAGED = BASE + r"\incoming\Quarter.CSV"
ARCHIVE = BASE + r"\evidence.jpg"
SCP = r"C:\Windows\System32\OpenSSH\scp.exe"
SSH = r"C:\Windows\System32\OpenSSH\ssh.exe"
TAR = r"C:\Windows\System32\tar.exe"
PULL = r"scp -p auditor@files.example:/srv/vault/Quarter.CSV .\incoming"
HELPER = 'ssh -x -l auditor -- files.example "scp -p -f /srv/vault/Quarter.CSV"'
PACK = "tar -czf evidence.jpg incoming"
REASONS = {
    "restricted-remote-file-staging",
    "corroborated-scp-fetch-helper",
    "materialized-remote-file-staging",
    "document-named-archive-request",
    "document-named-staging-archive",
}


def guid(n):
    return f"{{{n:08x}-aaaa-bbbb-cccc-000000000001}}"


def log(ident, code, sec, proc, image, **fields):
    return (ident, code, sec, proc, image, fields)


def fixture():
    return [
        log("pull", 1, 1, 11, SCP, CommandLine=PULL),
        log(
            "helper",
            1,
            2,
            12,
            SSH,
            ParentProcessGuid=guid(11),
            ParentProcessId="111",
            ParentImage=SCP,
            CommandLine=HELPER,
        ),
        log("stage", 11, 3, 11, SCP, TargetFilename=STAGED),
        log("pack", 1, 10, 13, TAR, CommandLine=PACK),
        log("archive", 11, 11, 13, TAR, TargetFilename=ARCHIVE),
    ]


def xml(row):
    ident, code, second, proc, image, overrides = row
    fields = {"ProcessGuid": guid(proc), "ProcessId": str(100 + proc), "Image": image, "User": r"ORG\Ava"}
    if code == 1:
        fields.update(LogonGuid=guid(101), CurrentDirectory=BASE)
    extra = overrides.copy()
    scope = extra.pop("SourcePath", SENSOR)
    root = ET.Element("Event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name=extra.pop("Provider", "Microsoft-Windows-Sysmon"))
    ET.SubElement(system, "EventID").text = str(code)
    ET.SubElement(system, "TimeCreated", SystemTime=str(1736509000 + second))
    ET.SubElement(system, "EventRecordID").text = str(500 + second)
    ET.SubElement(system, "Channel").text = extra.pop("Channel", "Microsoft-Windows-Sysmon/Operational")
    ET.SubElement(system, "Computer").text = extra.pop("Computer", HOST)
    data = ET.SubElement(root, "EventData")
    fields.update(extra)
    for name, value in fields.items():
        ET.SubElement(data, "Data", Name=name).text = value
    return ident, {"_source_path": scope, "raw_text": ET.tostring(root, encoding="unicode")}


def resolve(rows, review=False):
    obs = collect(map(xml, rows), review_context=review)
    selected = {r.ident: r for r in obs if any(reason in REASONS for _, _, reason in r.corroborated_signals)}
    return selected, predict(obs)


class WindowsCollectionTests(unittest.TestCase):
    def test_five_independent_records_reach_final_collection_top_three(self):
        for review in (False, True):
            marked, pred = resolve(fixture(), review)
            self.assertEqual(set(marked), {"pull", "helper", "stage", "pack", "archive"})
            self.assertEqual(set(pred["physical_id_set"]), set(marked))
            self.assertEqual(set(pred["ta_physical_ids"]), {"TA0009"})
            self.assertEqual(set(pred["ta_physical_ids"]["TA0009"]), {"stage", "pack", "archive"})
            self.assertEqual({row.host_identity for row in marked.values()}, {HOST})
            if review:
                for name, row in marked.items():
                    self.assertEqual(set(row.witnesses), set(marked) - {name})
                    self.assertFalse(row.review_only)

    def test_each_native_record_is_required(self):
        for idx in range(5):
            with self.subTest(idx=idx):
                rows = fixture()
                del rows[idx]
                self.assertFalse(resolve(rows)[0])

    def test_identity_and_logon_must_match_across_sensors_and_domains(self):
        for idx, key, value in [
            (1, "ParentProcessGuid", guid(44)),
            (1, "ParentProcessId", "115"),
            (1, "ParentImage", TAR),
            (1, "LogonGuid", guid(102)),
            (3, "LogonGuid", guid(102)),
            (3, "User", r"ORG\Operator"),
            (4, "ProcessGuid", guid(44)),
            (2, "ProcessId", "114"),
            (2, "Image", TAR),
            (2, "User", r"ORG\Operator"),
            (2, "Computer", "workstation.other.example"),
            (3, "SourcePath", "data/sensor-b/windows.xml"),
            (4, "Provider", "other-provider"),
            (1, "Channel", "System"),
        ]:
            with self.subTest(idx=idx, key=key):
                rows = fixture()
                rows[idx][-1][key] = value
                self.assertFalse(resolve(rows)[0])

    def test_ordinary_backup_upload_document_copy_and_unrelated_archives(self):
        cases = [
            (
                0,
                "CommandLine",
                "scp -p .\\incoming\\Quarter.CSV auditor@files.example:/srv/vault/Quarter.CSV",
            ),
            (0, "CommandLine", PULL.replace("/srv/vault", "/tmp")),
            (0, "CommandLine", PULL.replace(r".\incoming", r"..\incoming")),
            (0, "CommandLine", PULL.replace(r".\incoming", r"C:incoming")),
            (1, "CommandLine", HELPER.replace("Quarter.CSV", "QUARTER.CSV")),
            (1, "CommandLine", HELPER.replace("auditor", "backup")),
            (1, "CommandLine", HELPER.replace("files.example", "backup.example")),
            (1, "CommandLine", HELPER.replace("-x", "-oProxyCommand=other")),
            (1, "CommandLine", HELPER.replace("-x", "-X")),
            (1, "CommandLine", HELPER.replace("-f", "-t")),
            (2, "TargetFilename", STAGED.replace("Quarter.CSV", "quarter.txt")),
            (3, "CommandLine", PACK.replace("incoming", "unrelated")),
            (3, "CommandLine", PACK.replace("evidence.jpg", "evidence.tar.gz")),
            (3, "CommandLine", PACK.replace("evidence.jpg", "evidence.zip")),
            (3, "CommandLine", "tar -tf evidence.jpg incoming"),
            (3, "CommandLine", "tar -cf evidence.jpg --exclude=Quarter.CSV incoming"),
            (3, "CommandLine", "copy Quarter.CSV evidence.jpg"),
            (4, "TargetFilename", ARCHIVE + ".log"),
        ]
        for idx, field, value in cases:
            with self.subTest(value=value):
                rows = fixture()
                rows[idx][-1][field] = value
                self.assertFalse(resolve(rows)[0])

    def test_ambiguous_rewrite_deletion_lifetime_and_order_block_attribution(self):
        for extra in [
            log("other-write", 11, 5, 16, TAR, TargetFilename=STAGED),
            log("other-delete", 23, 6, 16, TAR, TargetFilename=STAGED),
            log("other-delete", 26, 6, 16, TAR, TargetFilename=STAGED),
            log("changed-output", 11, 12, 16, TAR, TargetFilename=ARCHIVE),
            log("exit-scp", 5, 2, 11, SCP),
            log("expired-helper", 5, 1, 12, SSH),
            log("exit-tar", 5, 10, 13, TAR),
            log("reused", 1, 13, 11, TAR),
        ]:
            with self.subTest(extra=extra[0]):
                self.assertFalse(resolve(fixture() + [extra])[0])
        for index, seconds in [(1, 4), (2, 10), (3, 2000), (4, 0)]:
            with self.subTest(index=index, sec=seconds):
                rows = fixture()
                row = list(rows[index])
                row[2] = seconds
                rows[index] = tuple(row)
                self.assertFalse(resolve(rows)[0])
        self.assertEqual(len(resolve(reversed(fixture()))[0]), 5)


if __name__ == "__main__":
    unittest.main()

"""A management transport or temp directory alone cannot incriminate neighboring activity."""
import base64
import unittest

from test_windows_sigma import record
from oxmole.detection import collect, predict
from oxmole.investigator import EvidenceReview


PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
PARENT = r"C:\Windows\System32\wsmprovhost.exe"
PG = "{4c23a9bb-0661-4188-a327-23c2fb6bb49b}"
PREF = "Set-MpPreference -DisableRealtimeMonitoring $true"


def remote(script):
    encoded = base64.b64encode(script.encode("utf-16le")).decode()
    return record(1, {"Image": PS, "CommandLine": "powershell.exe -NonInteractive -EncodedCommand " + encoded,
                      "ParentImage": PARENT, "ProcessGuid": PG, "ProcessId": "821"})


def write(path, code=11):
    return record(code, {"Image": PS, "TargetFilename": path, "ProcessGuid": PG, "ProcessId": "821"})


class WinRMEvidence(unittest.TestCase):
    def test_default_winrm_and_temp_write_remain_investigable_without_selecting_nearby_rows(self):
        records = [("launch", remote("Get-Date")), ("temp", write(r"C:\Windows\Temp\build\library.dll"))]
        for review in (True, False):
            rows = collect(records, review)
            self.assertEqual(set(r.ident for r in rows), {"launch", "temp"})
            self.assertTrue(all(r.signals for r in rows))
            self.assertFalse(predict(rows)["physical_id_set"])

    def test_recorded_policy_request_without_inheriting_routine_sibling_files(self):
        logs = [("change", remote("# policy job\n" + PREF)), ("temp", write(r"C:\Windows\Temp\other.dll"))]
        out = predict(collect(logs))
        self.assertEqual(out["physical_id_set"], ["change"])
        self.assertEqual(out["ta_physical_ids"], {"TA0112": ["change"]})
        for script in (f"Write-Output '{PREF}'", "if ($false) {\n" + PREF + "\n}", "# " + PREF,
                       "@'\n" + PREF + "\n'@", PREF + "\nSet-MpPreference -DisableRealtimeMonitoring $false"):
            self.assertFalse(predict(collect([("sample", remote(script))]))["physical_id_set"])

    def test_protected_system_writes_and_other_strong_actions_keep_their_own_evidence(self):
        for target in (r"C:\Windows\System32\example.dll", r"C:\Windows\Temp\..\System32\example.dll"):
            out = predict(collect([("write", write(target))]))
            self.assertIn("write", out["ta_physical_ids"]["TA0005"])

    def test_native_pe_detection_keeps_file_evidence_without_marking_every_detected_pe(self):
        target = r"C:\Products\Vendor\tool.exe"
        obj = write(target, 29)
        self.assertFalse(predict(collect([("write", obj)]))["physical_id_set"])
        rows = collect([("write", obj)], True)
        self.assertEqual((rows[0].kind, rows[0].operation), ("file", "executable-file-detected"))
        bogus = record(29, {"TargetFilename": target, "Image": PS, "ProcessGuid": PG}, provider="Other-Provider")
        self.assertFalse(collect([("other", bogus)]))

    def test_runtime_modules_and_policy_tests_cannot_inherit_or_validate_a_process_tactic(self):
        dll = {"Image": PS, "ImageLoaded": r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll",
               "Signature": "Microsoft Corporation", "Signed": "true", "SignatureStatus": "Valid",
               "ProcessGuid": PG, "ProcessId": "821"}
        probe = r"C:\Windows\Temp\__PSScriptPolicyTest_abcde123.f42.ps1"
        rows = collect([("process", remote("Get-Date")), ("module", record(7, dll)),
                        ("policy", write(probe)), ("offpath", record(7, dll|{"ImageLoaded":r"C:\Temp\clr.dll"})),
                        ("sig", record(7, dll|{"SignatureStatus":"Unavailable"})),
                        ("similar", write(probe + ".cmd"))], True)
        rows[0].signals = [("TA0006", 93, "independently-observed-sensitive-action")]
        pred = predict(rows)
        self.assertFalse({"module", "policy"}.intersection(pred["physical_id_set"]))
        self.assertEqual([r.ident for r in rows if r.review_role=="native-powershell-runtime"], ["module","policy"])
        review = EvidenceReview(rows, pred)
        for i in (1,2):
            self.assertIn(i, review.neighbors(0))
            self.assertFalse(review.supports(0,i,review.neighbors(0)[i]))

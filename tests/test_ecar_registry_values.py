import unittest

from oxmole.detection import detect
from oxmole.event import normalize
from oxmole.windows_signals import detect_windows


RUN = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Example"
ENV = r"\REGISTRY\USER\S-1-5-21-111-222-333-1000\Environment\windir"
STAGED = r"C:\Windows\Temp\example.vbs"
HIDDEN = "powershell.exe -NoProfile -WindowStyle Hidden -Command Get-Date"


def record(key=RUN, data=STAGED, action="ADD", **updates):
    properties = {"key": key, "value": key.rsplit("\\", 1)[-1], "type": "REG_SZ", "data": data,
                  "image_path": r"C:\Windows\System32\reg.exe"}
    properties.update(updates)
    return {"_source_path": "data/workstation/ecar.json", "timestamp_ms": 1750000000000,
            "hostname": "workstation.lab", "object": "REGISTRY", "action": action,
            "properties": properties}


class NativeRegistryValues(unittest.TestCase):
    def test_written_string_in_staging_path(self):
        for kind in ("REG_SZ", "REG_EXPAND_SZ"):
            signals = detect_windows(normalize(record(type=kind)))
            self.assertEqual([s[0] for s in signals], ["TA0003"])

    def test_environment_override_witness_claims_only_the_write(self):
        obj = record(ENV, HIDDEN)
        self.assertEqual(detect_windows(normalize(obj)),
                         [("", 85, "os-directory-value-replaced-with-hidden-interpreter")])
        result = detect([("registry-evidence", obj)])
        self.assertIn("registry-evidence", result["physical_id_set"])
        self.assertFalse(any("registry-evidence" in ids for ids in result["ta_physical_ids"].values()))

    def test_native_data_contradictions_and_benign_paths(self):
        for obj in (record(data=r"C:\Users\a\AppData\Local\Vendor\client.exe"),
                    record(data=r"C:\Windows\Temp\..\System32\client.exe"),
                    record(type="REG_BINARY"), record(value="Other"),
                    record(value_data=r"C:\Program Files\Vendor\app.exe"),
                    record(action="READ"), record(action="REMOVE"),
                    record(ENV, r"C:\Windows"), record(ENV, "powershell.exe -Command Get-Date"),
                    record(ENV, HIDDEN, action="READ"), record(ENV, HIDDEN, value="systemroot")):
            with self.subTest(obj=obj):
                self.assertEqual(detect_windows(normalize(obj)), [])

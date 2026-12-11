"""Regression cases for extracting the actual key and value from reg.exe logs."""

import unittest

from oxmole.windows_signals import _process_signals


TOOL = r"c:\windows\system32\reg.exe"
KEY = r"hkcu\software\microsoft\windows\currentversion\run"
VALUE = r"c:\users\public\sample fixture.exe"


def autorun(command):
    return [score for _, score, why in _process_signals(command, TOOL, "") if why == "autorun-registered-by-command"]


class WindowsAutorunTests(unittest.TestCase):
    def test_quoted_and_unquoted_actual_key(self):
        for key in [KEY, f'"{KEY}"', KEY + "once"]:
            with self.subTest(key=key):
                self.assertEqual(autorun(f'"{TOOL}" add {key} /v fixture /d "{VALUE}" /f'), [84])

    def test_evidence_is_the_written_value(self):
        self.assertEqual(autorun(f'reg add {KEY} /v "{VALUE}" /d "c:\\windows\\fixture.exe"'), [69])
        for cmd in [
            f'reg query {KEY} /v "{VALUE}"',
            f'reg add "hkcu\\software\\vendor" /v "{KEY}" /d "{VALUE}"',
            f'reg add {KEY}\\nested /v fixture /d "{VALUE}"',
            f'reg add {KEY} /v fixture',
            f'reg add {KEY} /d "{VALUE}" /d low',
            f'reg add {KEY} /t reg_binary /d 01',
            f'reg add "{KEY} /d fixture',
        ]:
            with self.subTest(cmd=cmd):
                self.assertEqual(autorun(cmd), [])

    def test_normal_per_user_installation_remains_below_detection_threshold(self):
        for app in (r"c:\users\operator\appdata\local\vendor\sync.exe",
                    r"%localappdata%\vendor\client.exe", r"c:\program files\vendor\startup.exe"):
            with self.subTest(app=app):
                self.assertEqual(autorun(f'reg add {KEY} /v client /d "{app}"'), [69])
        self.assertEqual(autorun(f'reg add {KEY} /v client /d "%localappdata%\\temp\\item.exe"'), [84])

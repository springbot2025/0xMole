"""Exercise native boot-script provenance through the production collector."""

import unittest

from oxmole.detection import collect
from oxmole.linux_boot_script import CAUSE
from test_linux_account_audit import entry
from test_linux_account_origin import argv


def sequence(path="/etc/rc.d/rc.local", unit="rc-local"):
    def syscall(seq, tool, pid, ppid, interactive):
        login = (
            "auid=1010 ses=73 tty=pts5" if interactive else "auid=4294967295 ses=4294967295 tty=(none)"
        )
        code = "268" if seq == 1 else "59"
        return entry(
            "SYSCALL",
            seq,
            seq,
            f"arch=c000003e syscall={code} success=yes exit=0 "
            f'a0=ffffff9c a1=0 a2=1ed pid={pid} ppid={ppid} uid=0 euid=0 {login} exe="{tool}"',
        )

    def script(seq):
        return entry(
            "PATH", seq, seq, f'item=0 name="{path}" inode=5829 dev=08:02 mode=0100755 nametype=NORMAL'
        )

    opaque = 'import base64;exec(base64.b64decode("' + "ICAg" * 10 + '"))'
    return {
        "mode": syscall(1, "/usr/bin/chmod", 25, 24, True),
        "prepared-file": script(1),
        "manager": syscall(2, "/usr/bin/systemctl", 31, 30, True),
        "request": argv(["systemctl", "start", unit], 2),
        "interpreter": syscall(3, "/usr/bin/bash", 32, 1, False),
        "interpret": argv(["/bin/bash", path, "start"], 3),
        "active-file": script(3),
        "child": syscall(4, "/usr/bin/python3", 33, 32, False),
        "program": argv(["python3", "-c", opaque], 4),
        "confirmed": entry(
            "SERVICE_START",
            5,
            5,
            f'pid=1 uid=0 msg=\'unit={unit} comm="systemd" '
            'exe="/usr/lib/systemd/systemd" res=success\'',
        ),
    }


def matches(records):
    return {
        r.ident: t
        for r in collect(records.items())
        for t, _, reason in r.corroborated_signals
        if reason == CAUSE
    }


class BootScriptTests(unittest.TestCase):
    def test_causal_roles_across_native_representations(self):
        for path, unit in (
            ("/etc/rc.d/rc.local", "rc-local"),
            ("/etc/init.d/night-import", "night-import"),
        ):
            records = sequence(path, unit)
            for source in (records, dict(reversed(records.items()))):
                evidence = matches(source)
                self.assertEqual(set(source) - {"manager"}, set(evidence))
                self.assertEqual(
                    {"program": "TA0002", "confirmed": "TA0003", "active-file": "TA0003"},
                    {ref: ta for ref, ta in evidence.items() if ta},
                )

    def test_missing_or_contradictory_correlated_records(self):
        for key, old, new in (
            ("prepared-file", "inode=5829", "inode=5828"),
            ("active-file", "08:02", "08:03"),
            ("manager", "ses=73", "ses=74"),
            ("confirmed", "res=success", "res=failed"),
            ("interpreter", "ppid=1 ", "ppid=40 "),
            ("child", "ppid=32", "ppid=34"),
            ("mode", "a2=1ed", "a2=1a4"),
        ):
            with self.subTest(key=key):
                s = sequence()
                s[key]["raw_text"] = s[key]["raw_text"].replace(old, new)
                self.assertFalse(matches(s))
        for key in ("program", "confirmed", "active-file", "request"):
            s = sequence()
            s.pop(key)
            self.assertFalse(matches(s))

    def test_ordinary_child_and_new_boot(self):
        s = sequence()
        s["program"] = argv(["python3", "-c", "print(42)"], 4)
        self.assertFalse(matches(s))
        s = sequence()
        s["confirmed"]["boot_id"] = "f" * 32
        self.assertFalse(matches(s))

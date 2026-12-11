import unittest

from oxmole.detection import collect, predict
from oxmole.linux_terminal_discovery import _pty_target
from test_linux_service_execution import fixture, syscall
from test_native_linux_audit import execve


def operations():
    # Each entry represents a successful, already recorded exec in a synthetic audit trail.
    result = fixture()
    seqs = (("allocator", 30, "/usr/bin/python3.11", 200, 175, "(none)",
             ("python3", "-c", 'import pty; pty.spawn("/bin/bash")')),
            ("terminal", 31, "/usr/bin/bash", 201, 200, "pts2", ("/bin/bash",)),
            ("inventory", 34, "/usr/bin/bash", 204, 201, "pts2", ("bash", "./local-inventory")),
            ("identity", 35, "/usr/bin/whoami", 207, 204, "pts2", ("whoami",)),
            ("host", 36, "/usr/bin/uname", 210, 204, "pts2", ("uname", "-a")),
            ("controls", 37, "/usr/sbin/aa-status", 212, 204, "pts2", ("aa-status",)))
    for name, serial, image, pid, parent, tty, words in seqs:
        result[name] = syscall(serial, 59, image, pid, parent, tty=tty)
        result[name + "-argv"] = execve(words, serial=serial)
    return result


def detections(events, review=False):
    rows = collect(((k, v) for k, v in events.items() if v), review)
    selected = predict([r for r in rows if not r.review_only])
    return {r.ident for r in rows if any(why == "service-terminal-with-multi-domain-discovery"
            for _, _, why in r.corroborated_signals) and r.ident in selected["physical_id_set"]}


class TerminalTests(unittest.TestCase):
    def test_distinct_exec_and_discovery_steps(self):
        full = operations()
        expected = {k for k in full if k not in fixture()}
        self.assertEqual(detections(full), expected)
        self.assertEqual(detections(full, True), expected)
        self.assertEqual(_pty_target("from pty import spawn as start; start('/bin/sh')"), "/bin/sh")

    def test_unrelated_terminal_normal_inventory_and_missing_branch(self):
        variants = {
            "ordinary-inventory": {"producer": None},
            "other-euid": {"allocator": syscall(30, 59, "/usr/bin/python3.11", 200, 175, uid=66, euid=66)},
            "other-host": {"terminal": dict(operations()["terminal"], _source_path="data/a.other/audit.log")},
            "authenticated-terminal": {"terminal": syscall(31, 59, "/usr/bin/bash", 201, 200, tty="pts2", auid=1002, ses=12)},
            "wrong-terminal": {"controls": syscall(37, 59, "/usr/sbin/aa-status", 212, 204, tty="pts3")},
            "unrelated-inventory": {"inventory": syscall(34, 59, "/usr/bin/bash", 204, 777, tty="pts2")},
            "only-basic-queries": {"controls-argv": None, "controls": None},
            "contradictory-exec": {"other": syscall(34, 59, "/usr/bin/bash", 204, 206, tty="pts2")},
            "quoted-example": {"allocator-argv": execve(("python3", "-c", 'print("pty.spawn")'), serial=30)},
            "competing-terminal": {"other": syscall(29, 59, "/usr/bin/python3", 213, 179),
                                   "other-args": execve(("python3","-c",'import pty; pty.spawn("/bin/sh")'), serial=29)},
        }
        for name, changes in variants.items():
            with self.subTest(name=name):
                self.assertFalse(detections(operations() | changes))

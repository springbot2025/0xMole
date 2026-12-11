import base64
import shlex
import unittest

from oxmole.detection import collect, predict
from oxmole.linux_service_execution import feeds_python, opaque_execution
from test_native_linux_audit import execve, line


# The encoded string contains only fixture text. All tests pass inert records to the reader.
BODY = base64.b64encode(b"fixture text with no program or network instructions").decode()
EXPR = f"import base64;exec(base64.b64decode('{BODY}'))"
PIPE = "echo " + shlex.quote(EXPR) + " | python3 -"


def syscall(serial, call, image, pid, parent, **overrides):
    fields = dict(arch="c000003e", syscall=call, success="yes", exit=0, pid=pid, ppid=parent,
                  uid=57, euid=57, auid=4294967295, ses=4294967295, tty="(none)", exe=f'"{image}"')
    fields.update(overrides)
    return line("SYSCALL", " ".join(f"{k}={v}" for k, v in fields.items()), serial=serial)


def fixture():
    return dict(
        worker=syscall(10, 42, "/usr/sbin/httpd", 110, 80),
        shell=syscall(15, 59, "/usr/bin/dash", 120, 110),
        producer=execve(("sh", "-c", PIPE), serial=15),
        python=syscall(20, 59, "/usr/bin/python3.11", 130, 120),
        request=execve(("python3", "-"), serial=20),
        connect=syscall(25, 42, "/usr/bin/python3.11", 130, 120),
        peer=line("SOCKADDR", "saddr=020001BBC00002010000000000000000", serial=25))


class LinuxServiceExecution(unittest.TestCase):
    def test_receives_supported_semantics_without_evaluating_data(self):
        self.assertTrue(opaque_execution(EXPR))
        self.assertTrue(feeds_python(PIPE))
        self.assertTrue(feeds_python("echo init; " + PIPE))
        for txt in (repr(EXPR), "if False: " + EXPR, "print(" + repr(EXPR) + ")",
                    "import base64;exec('plain')", EXPR + "; print(1)"):
            self.assertFalse(opaque_execution(txt))
        for txt in (shlex.quote(PIPE), "echo " + shlex.quote(PIPE), PIPE + " > /tmp/result",
                    "echo " + shlex.quote(EXPR + " | python3 -"), PIPE.replace(" | ", " \\| "),
                    PIPE.replace("echo", "printf '%s'", 1), PIPE.replace("python3 -", "cat -")):
            self.assertFalse(feeds_python(txt))

    def test_actual_entry_records_and_tactic_evidence(self):
        for review in (False, True):
            rows = collect(reversed(list(fixture().items())), review_context=review)
            pred = predict([r for r in rows if not r.review_only])
            self.assertEqual(set(pred["physical_id_set"]), {"shell", "producer", "python", "request", "connect"})
            self.assertEqual(set(pred["ta_physical_ids"]), {"TA0002"})
            self.assertNotIn("connect", pred["ta_physical_ids"]["TA0002"])
            for row in rows:
                if row.ident in pred["physical_id_set"]:
                    self.assertNotIn(BODY, str(row.review_activity))
        direct = fixture()
        for name in ("shell", "producer"):
            del direct[name]
        direct["python"] = syscall(20, 59, "/usr/bin/python3.11", 130, 110)
        direct["request"] = execve(("python3", "-c", EXPR), serial=20)
        direct["connect"] = syscall(25, 42, "/usr/bin/python3.11", 130, 110)
        self.assertEqual(set(predict(collect(direct.items()))["physical_id_set"]), {"request", "python", "connect"})

    def test_missing_links_authorized_sessions_and_identity_boundaries(self):
        variants = {
            "missing-worker": {"worker": None}, "missing-origin": {"producer": None}, "missing-peer": {"peer": None},
            "harmless-request": {"producer": execve(("sh", "-c", "echo ready | python3 -"), serial=15)},
            "different-host": {"connect": dict(fixture()["connect"], _source_path="data/alpha.other/audit.log")},
            "other-network-process": {"connect": syscall(25, 42, "/usr/bin/python3.11", 135, 120)},
            "new-parent": {"connect": syscall(25, 42, "/usr/bin/python3.11", 130, 119)},
            "no-success": {"connect": syscall(25, 42, "/usr/bin/python3.11", 130, 120, success="no", exit=-1)},
            "signed-in": {"python": syscall(20, 59, "/usr/bin/python3.11", 130, 120, auid=1050, ses=2)},
            "reused-python": {"exit": syscall(23, 231, "/usr/bin/python3.11", 130, 120)},
            "reused-worker": {"exit": syscall(12, 231, "/usr/sbin/httpd", 110, 80)},
            "conflicting-argv": {"other-request": execve(("python3", "-"), serial=20)},
            "other-python-major": {"request": execve(("python2", "-"), serial=20)},
            "normal-local-service": {"peer": line("SOCKADDR", "saddr=020001BB7F0000010000000000000000", serial=25)},
        }
        for name, mutations in variants.items():
            with self.subTest(name=name):
                events = fixture() | mutations
                rows = collect(((k,v) for k,v in events.items() if v))
                self.assertFalse(predict(rows)["physical_id_set"])

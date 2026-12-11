import unittest
from unittest.mock import patch

from oxmole.event import normalize
from oxmole.native_linux_audit import NativeAuditCollector


STAMP = "1760000001.123"
PATH = "data/alpha.example/audit.log"


def line(kind, body, stamp=STAMP, serial=22, node="", path=PATH, sender=""):
    raw = (f"node={node} " if node else "") + f"type={kind} msg=audit({stamp}:{serial}): {body}"
    if sender:
        raw = f"<13>1 2025-10-09T01:01:00Z {sender} auditd - - - " + raw
    return {"raw_text": raw, "_source_path": path}


def syscall(image, call=59, result=0, success="yes", pid=200, ppid=155, session=8, tty="(none)", **kw):
    body = (f'arch=c000003e syscall={call} success={success} exit={result} a0=11 a1=41 a2=41 '
            f'pid={pid} ppid={ppid} auid=1001 ses={session} tty={tty} exe="{image}"')
    return line("SYSCALL", body, **kw)


def execve(args, **kw):
    tokens = [f'a{i}="{arg}"' if not any(c in arg for c in ' \t"') else
              f"a{i}={arg.encode().hex()}" for i, arg in enumerate(args)]
    return line("EXECVE", f"argc={len(args)} " + " ".join(tokens), **kw)


def proctitle(args, **kw):
    return line("PROCTITLE", "proctitle=" + "\0".join(args).encode().hex(), **kw)


def observed(records, review=True):
    collect = NativeAuditCollector(review)
    for ident, record in records.items():
        collect.feed(ident, normalize(record), record)
    rows = []
    collect.apply(rows)
    return {row.ident: row for row in rows}


class NativeLinuxAudit(unittest.TestCase):
    archive = ("/bin/tar", "-czf", "/tmp/Record-A.tgz", "/home/PersonA")

    def test_two_native_records_and_case_preserving_arguments(self):
        s = syscall("/usr/bin/tar")
        a = execve(self.archive)
        self.assertFalse(observed({"s": s, "a": a}, False))
        rows = observed({"a": a, "title": proctitle(self.archive), "s": s})
        self.assertEqual(rows["a"].review_signals[0][0], "TA0009")
        self.assertEqual(rows["a"].witnesses, ("s", "title"))
        self.assertIn("/home/PersonA", rows["a"].review_activity[0])
        self.assertEqual(rows["a"].review_activity[1], "/tmp/Record-A.tgz")
        old = observed({"s": s, "a": a, "prior-title": proctitle(["daemon: previously running"])})
        self.assertEqual(old["a"].witnesses, ("s",))
        self.assertFalse(observed({"a": a}))
        self.assertFalse(observed({"s": s, "a": execve(self.archive, stamp="1760000001.124")}))
        self.assertFalse(observed({"s": s, "a": execve(self.archive, serial=23)}))
        self.assertFalse(observed({"s": s, "a": a, "again": s}))

    def test_ordinary_archiving_and_cron_remain_quiet(self):
        for args, sys in [
            (["tar", "czf", "/var/backups/daily.tar.gz", "/home/PersonA"], syscall("/bin/tar")),
            (["tar", "czf", "/tmp/housekeeping.tar.gz", "/var/log"], syscall("/bin/tar")),
            (self.archive, syscall("/bin/tar", tty="pts0")),
            (self.archive, syscall("/bin/tar", session=4294967295)),
            (self.archive, syscall("/bin/tar", result=-1, success="no")),
            (["ps", "aux"], syscall("/usr/bin/ps")),
        ]:
            with self.subTest(args=args):
                self.assertFalse(observed({"s": sys, "a": execve(args)}))

    def test_rejects_malformed_exec_and_truncated_title(self):
        s = syscall("/usr/bin/tar")
        for body in ("argc=" + "9"*6000, "argc=４ a0=\"tar\"", 'argc=4 a0="tar" a1="czf"',
                     'argc=1 a0_len=999 a0[0]="tar"', 'argc=1 a0="tar" a0="tar"'):
            self.assertFalse(observed({"s": s, "t": proctitle(self.archive), "a": line("EXECVE", body)}))
        long = list(self.archive)
        long[-1] = "/home/" + "X"*120
        self.assertFalse(observed({"s": s, "t": proctitle(long)}))

    def test_nodes_collectors_and_real_forwarded_sender_separate_reused_serial(self):
        source = {"path": "data/relay.example/syslog", "sender": "node-a.site"}
        self.assertTrue(observed({"s": syscall("/bin/tar", **source), "a": execve(self.archive, **source)}))
        for change in ({"sender": "node-b.site"}, {"sender": "-"}, {"path": "data/other-relay/syslog"},
                       {"node": "node-b.site"}):
            self.assertFalse(observed({"s": syscall("/bin/tar", **source),
                                       "a": execve(self.archive, **(source | change))}))
        self.assertFalse(observed({"s": syscall("/bin/tar", path="data/a.one/audit.log"),
                                   "a": execve(self.archive, path="data/a.two/audit.log")}))
        self.assertFalse(observed({"s": syscall("/bin/tar", node="alpha.one"),
                                   "a": execve(self.archive, node="alpha.two")}))

    def test_verified_child_and_precise_file_write(self):
        rows = {"parent": syscall("/dev/shm/fixture-worker", 56, 200, pid=155, ppid=1,
                                  stamp="1760000000.381", serial=5),
                "new": syscall("/usr/bin/tar"), "args": execve(self.archive),
                "open": syscall("/usr/bin/tar", 257, 6, stamp="1760000001.325", serial=24),
                "path": line("PATH", 'item=0 name="/tmp/Record-A.tgz" nametype=CREATE',
                             stamp="1760000001.325", serial=24)}
        self.assertEqual(observed(rows, False)["args"].corroborated_signals[0][0], "TA0009")
        for key in rows:
            self.assertFalse(observed({k: v for k, v in rows.items() if k != key}, False))
        altered = dict(rows, parent=syscall("/dev/shm/fixture-worker", 56, 201, pid=155,
                                           stamp="1760000000.381", serial=5))
        self.assertFalse(observed(altered, False))
        wrong = dict(rows, path=line("PATH", 'item=0 name="/tmp/record-a.tgz" nametype=CREATE',
                                    stamp="1760000001.325", serial=24))
        self.assertFalse(observed(wrong, False))
        discovery = {"parent": rows["parent"], "new": syscall("/bin/ps"), "args": execve(["ps", "-ef"])}
        self.assertEqual(observed(discovery, False)["args"].corroborated_signals[0][0], "TA0007")
        self.assertFalse(observed({"new": discovery["new"], "args": discovery["args"]}))

    def test_edit_requires_actual_same_object_replacement_and_known_startup_directory(self):
        expression = r"s|^#!/bin/bash$|#!/bin/bash\n/tmp/nonexistent-test-fixture \&|"
        def operation(target):
            return {"cmd": execve(["sed", "-i", "-e", expression, target]), "sys": syscall("/usr/bin/sed"),
                    "effect": syscall("/usr/bin/sed", 82, 0, stamp="1760000001.180", serial=29),
                    "target": line("PATH", f'item=2 name="{target}" nametype=CREATE',
                                   stamp="1760000001.180", serial=29)}
        generic = operation("/usr/local/lib/application-helper")
        self.assertFalse(observed(generic, False))
        self.assertEqual(observed(generic)["cmd"].review_signals[0][0], "TA0003")
        startup = operation("/etc/profile.d/example.sh")
        self.assertEqual(observed(startup, False)["cmd"].corroborated_signals[0][0], "TA0003")
        self.assertFalse(observed({k: v for k, v in startup.items() if k != "effect"}))
        self.assertFalse(observed(dict(startup, cmd=execve(["sed", "-i", "s/green/blue/", "/etc/profile.d/example.sh"]))))
        service = dict(startup, cmd=execve(["sed", "-i", expression.replace("/tmp/", "/usr/bin/"), "/etc/profile.d/example.sh"]))
        self.assertFalse(observed(service, False))

    def test_alternate_archive_options_and_unverified_title(self):
        s = syscall("/usr/bin/tar")
        self.assertFalse(observed({"s": s, "proctitle": proctitle(self.archive)}))
        for flags in [("--gzip", "--file=/tmp/Target.tgz", "--create"), ("-c", "-z", "-f", "/tmp/Target.tgz")]:
            argv = ("tar", *flags, "--", "/root/.ssh")
            self.assertTrue(observed({"s": s, "exec": execve(argv)})["exec"].review_signals)

    def test_quota_preserves_existing_action_and_other_sources(self):
        rows = {"a": execve(self.archive), "s": syscall("/usr/bin/tar")}
        for n in range(10):
            rows[f"sys-{n}"] = syscall("/usr/bin/tar", serial=30+n)
            rows[f"arg-{n}"] = execve(self.archive, serial=30+n)
        rows["b"] = execve(self.archive, path="data/other/audit.log")
        rows["bs"] = syscall("/usr/bin/tar", path="data/other/audit.log")
        with patch("oxmole.native_linux_audit.MAX_ACTIONS", 2), patch("oxmole.native_linux_audit.MAX_GROUPS", 2):
            result = observed(rows)
            self.assertTrue({"a", "b"}.issubset(result))
            invalid = observed(rows | {"dup": syscall("/usr/bin/tar")})
            self.assertNotIn("a", invalid)
            self.assertIn("b", invalid)


if __name__ == "__main__":
    unittest.main()

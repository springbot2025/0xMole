import unittest

from test_native_linux_audit import execve, line, observed
from oxmole.event import normalize
from oxmole.native_linux_audit import _native_audit_header


def kernel(image, call, serial, *, pid=400, ppid=300, user=1100, euid=0, session=12, tty="pts2",
           result=0, success="yes", a1="0", a2="0", arch="c000003e", **origin):
    fields = (f'arch={arch} syscall={call} success={success} exit={result} a0=0 a1={a1} a2={a2} '
              f'pid={pid} ppid={ppid} auid={user} euid={euid} ses={session} tty={tty} exe="{image}"')
    return line("SYSCALL", fields, serial=serial, **origin)


def request(prefix, args, serial, *, image=None, **scope):
    origin = {k: v for k, v in scope.items() if k in {"node", "path", "stamp", "sender"}}
    return {prefix + "-sys": kernel(image or "/usr/bin/" + args[0], 59, serial, **scope),
            prefix: execve(args, serial=serial, **origin)}


def obj(name, role, serial, mode="0100600", **origin):
    return line("PATH", f'item=0 name="{name}" nametype={role} mode={mode}', serial=serial, **origin)


class NativeAuditEvidence(unittest.TestCase):
    def test_credential_operand_requires_matching_successful_file_open(self):
        reads = request("read", ["head", "-n", "3", "/etc/shadow"], 1)
        reads["open"] = kernel("/usr/bin/head", 257, 2, result=3, a2="80000")
        reads["path"] = obj("/etc/shadow", "NORMAL", 2)
        rows = observed(reads)
        self.assertEqual({ident for ident, row in rows.items() if row.corroborated_signals}, {"read", "open", "path"})
        self.assertEqual(rows["read"].review_signals[0][0], "TA0006")
        self.assertIn("does not record returned file bytes", rows["read"].review_note)
        self.assertEqual(rows["open"].audit_event, rows["path"].audit_event)
        self.assertNotEqual(rows["read"].audit_event, rows["open"].audit_event)
        self.assertEqual(rows["read"].audit_event, _native_audit_header(normalize(reads["read"]), reads["read"])[0])
        for scope in [{"a2": "200000"}, {"a2": "10000"}, {"a2": "200"}, {"a2": "1"}, {"a2": "2"},
                      {"success": "no", "result": -13}, {"ppid": 2000}, {"pid": 999},
                      {"session": 77}, {"euid": 11}, {"tty": "pts3"},
                      {"stamp": "1760000021.123"}, {"node": "other"}, {"arch": "unknown"}]:
            with self.subTest(scope=scope):
                altered = kernel("/usr/bin/head", 257, 2, **({"result": 3} | scope))
                self.assertFalse(observed(reads | {"open": altered}))
        for wrong in [obj("/etc/gshadow", "NORMAL", 2), obj("/etc/shadow", "PARENT", 2),
                      obj("/etc/shadow", "NORMAL", 2, mode="0120777")]:
            self.assertFalse(observed(reads | {"path": wrong}))
        self.assertFalse(observed({k: v for k, v in reads.items() if k != "open"}))
        self.assertFalse(observed(reads | {"again": reads["path"]}))

    def test_read_roles_normal_services_and_reused_process_ids(self):
        def inspect(args, target, **scope):
            return (request("args", args, 1, **scope) |
                    {"effect": kernel("/usr/bin/" + args[0], 257, 3, result=3, **scope),
                     "obj": obj(target, "NORMAL", 3)})
        self.assertFalse(observed(inspect(["cp", "/tmp/copy", "/etc/shadow"], "/etc/shadow")))
        self.assertFalse(observed(inspect(["cat", "/etc/passwd"], "/etc/passwd")))
        self.assertFalse(observed(inspect(["sshd", "/etc/shadow"], "/etc/shadow")))
        self.assertFalse(observed(inspect(["cat", "/etc/shadow"], "/etc/shadow", user=0, tty="(none)"), False))
        alternate = inspect(["cat", "/home/person/.ssh/id_ed25519"], "/home/person/.ssh/id_ed25519")
        self.assertTrue(observed(alternate, False))
        self.assertFalse(observed(inspect(["cat", "/home/person/.ssh/id_ed25519.pub"], "/home/person/.ssh/id_ed25519.pub")))
        reused = alternate | request("later", ["cat", "/home/person/.ssh/id_ed25519"], 2)
        result = observed(reused, False)
        self.assertNotIn("args", result)
        self.assertIn("later", result)

    def test_backup_attempt_and_completed_entry_have_distinct_evidence(self):
        rec = request("remove", ["rm", "--recursive", "--force", "--", "/srv/backups"], 2)
        failed = {"effect": kernel("/usr/bin/rm", 263, 3, result=-2, success="no"),
                  "obj": obj("/srv/backups/", "PARENT", 3, mode="040700")}
        rows = observed(rec | failed)
        self.assertEqual(rows["remove"].review_signals[0][0], "TA0040")
        self.assertIn("errno 2", rows["remove"].review_note)
        self.assertEqual(rows["obj"].operation, "backup-remove-failed")
        self.assertFalse(observed(rec))
        self.assertFalse(observed(rec | failed | {"obj": obj("/srv/backups/subdir", "PARENT", 3)}))
        self.assertFalse(observed(rec | failed | {"effect": kernel("/usr/bin/rm", 263, 3, pid=555, result=-2, success="no")}))
        self.assertFalse(observed(request("remove", ["rm", "-rf", "/srv/backups/yesterday"], 2) | failed))
        self.assertFalse(observed(request("remove", ["rm", "-f", "/srv/backups"], 2) | failed))
        deleted = {"effect": kernel("/usr/bin/rm", 263, 3), "obj": obj("/srv/backups/checkpoint", "DELETE", 3)}
        self.assertEqual(observed(rec | deleted)["obj"].operation, "backup-entry-deleted")
        background = request("remove", ["rm", "-rf", "/srv/backups"], 2, tty="?")
        self.assertFalse(observed(background | deleted | {"effect": kernel("/usr/bin/rm", 263, 3, tty="?")}, False))

    def test_mounted_path_is_review_only_with_preceding_related_credential_request(self):
        credential = request("priv", ["cat", "/etc/app/private-key.pem"], 1, pid=201)
        shared = request("shared", ["cat", "/mnt/documents/meeting.txt"], 2)
        self.assertFalse(observed(shared))
        self.assertFalse(observed(credential | shared, False))
        rows = observed(credential | shared)
        self.assertIn("Mount type, successful open and transfer are unverified", rows["shared"].review_note)
        self.assertEqual(rows["shared"].review_signals[0][0], "TA0009")
        for scope in [{"ppid": 11}, {"tty": "pts7"}, {"user": 14}, {"euid": 99}, {"stamp": "1760000101.124"}]:
            self.assertFalse(observed(credential | request("shared", ["cat", "/mnt/documents/meeting.txt"], 2, **scope)))
        self.assertFalse(observed(credential | request("shared", ["cat", "/mnt/documents/meeting.txt"], 2, pid=201)))

    def test_compressor_must_match_requested_type_and_actual_ancestry(self):
        archive = request("archive", ["tar", "-cJf", "/var/tmp/work.xz", "/root/.ssh"], 10, tty="?")
        shell = request("shell", ["sh", "-c", "xz"], 11, image="/bin/dash", pid=450, ppid=400, tty="?")
        compressor = request("compressor", ["xz"], 12, pid=451, ppid=450, tty="?")
        self.assertEqual(observed(archive | shell | compressor, False)["archive"].corroborated_signals[0][0], "TA0009")
        self.assertFalse(observed(archive | compressor, False))
        for scope in [{"euid": 5}, {"tty": "pts3"}, {"session": 8}, {"ppid": 999}, {"stamp": "1760000005.124"}]:
            child = request("compressor", ["xz"], 12, **({"pid": 451, "ppid": 450, "tty": "?"} | scope))
            self.assertFalse(observed(archive | shell | child, False))
        wrong_type = request("compressor", ["gzip"], 12, pid=451, ppid=400, tty="?")
        self.assertFalse(observed(archive | wrong_type, False))
        direct = request("direct", ["xz", "-c"], 11, pid=452, ppid=400, tty="?")
        self.assertTrue(observed(archive | direct, False))
        self.assertFalse(observed(archive | direct | shell | compressor, False))

    def test_sftp_change_and_script_install_must_refer_to_the_same_executable(self):
        target, payload = "/usr/share/utility/job.sh", "/usr/local/bin/installed-tool"
        expr = r"s|^#!/bin/sh$|#!/bin/sh\n" + payload + r" \&|"
        script = (request("edit", ["sed", "-i", expr, target], 5, tty="?") |
                  {"replace": kernel("/usr/bin/sed", 82, 6, tty="?"), "new": obj(target, "CREATE", 6)})
        chmod = {"enable": kernel("/usr/libexec/openssh/sftp-server", 90, 2, pid=350, tty="?", a1="1ed"),
                 "remote-file": obj(payload, "NORMAL", 2, "0100644")}
        self.assertTrue(observed(script | chmod, False)["edit"].corroborated_signals)
        for patch in [{"remote-file": obj(payload, "NORMAL", 2, "0100755")},
                      {"remote-file": obj(payload + "-other", "NORMAL", 2, "0100644")},
                      {"enable": kernel("/usr/libexec/openssh/sftp-server", 90, 2, pid=350, tty="?", a1="1a4")},
                      {"enable": kernel("/usr/libexec/openssh/sftp-server", 90, 2, pid=350, tty="?", a1="1ed", ppid=8)},
                      {"edit-sys": kernel("/usr/bin/sed", 59, 5, tty="?", euid=7)}]:
            self.assertFalse(observed(script | chmod | patch, False))


if __name__ == "__main__":
    unittest.main()

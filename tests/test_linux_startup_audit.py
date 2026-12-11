import unittest

from test_native_audit_evidence import kernel, obj, request
from test_native_linux_audit import line, observed


class StartupTransactions(unittest.TestCase):
    def test_verified_new_inode_after_editor_backup_does_not_infer_key_contents(self):
        path = "/home/developer/.ssh/authorized_keys"
        edit = request("edit", ["vim", path], 1, image="/usr/bin/vim.basic")
        def item(name, role, serial, inode, device="08:02"):
            return line("PATH", f'item=1 name="{name}" nametype={role} mode=0100600 inode={inode} dev={device}', serial=serial)
        src = ".ssh/authorized_keys"
        rows = edit | {"rename": kernel("/usr/bin/vim.basic", 82, 2),
                       "old": item(src, "DELETE", 2, 195), "backup": item(src + "~", "CREATE", 2, 195),
                       "cwd1": line("CWD", 'cwd="/home/developer"', serial=2),
                       "meta": kernel("/usr/bin/vim.basic", 188, 3),
                       "new": item(src, "NORMAL", 3, 202), "cwd2": line("CWD", 'cwd="/home/developer"', serial=3)}
        self.assertTrue(observed(rows)["new"].review_signals)
        self.assertFalse(observed(rows, False))
        for patch in [{"new": item(src, "NORMAL", 3, 195)}, {"new": item(src, "NORMAL", 3, 202, device="08:03")},
                      {"old": item(src, "DELETE", 2, 160)}, {"backup": item(".ssh/.authorized_keys.swp", "CREATE", 2, 195)},
                      {"meta": kernel("/usr/bin/vim.basic", 188, 3, success="no", result=-1)}]:
            self.assertFalse(observed(rows | patch))
        for key in rows:
            self.assertFalse(observed({k: v for k, v in rows.items() if k != key}))

    def test_relative_spool_commit_requires_cwd_and_real_commit(self):
        cmd = request("command", ["crontab", "-e"], 40)
        effect = kernel("/usr/bin/crontab", 82, 43)
        records = cmd | {"effect": effect, "dest": obj("crontabs/jordan", "CREATE", 43),
                         "cwd": line("CWD", 'cwd="/var/spool/cron"', serial=43)}
        rows = observed(records)
        self.assertEqual(rows["dest"].review_signals[0][0], "TA0003")
        self.assertEqual(rows["dest"].review_activity[1], "/var/spool/cron/crontabs/jordan")
        self.assertIn("command", rows["dest"].witnesses)
        self.assertFalse(observed(records, False))
        for patch in [{"cwd": line("CWD", 'cwd="/var/tmp"', serial=43)}, {"dest": obj("crontabs/user~", "CREATE", 43)},
                      {"dest": obj("crontabs/jordan", "DELETE", 43)}, {"dest": obj("../crontabs/jordan", "CREATE", 43)},
                      {"effect": kernel("/usr/bin/crontab", 82, 43, success="no", result=-2)},
                      {"effect": kernel("/usr/bin/crontab", 264, 43, a2="9")}, {"also": records["cwd"]},
                      {"effect": kernel("/usr/bin/crontab", 82, 43, pid=920)},
                      {"effect": kernel("/usr/bin/crontab", 82, 43, tty="pts7")}]:
            self.assertFalse(observed(records | patch))
        self.assertFalse(observed({k: v for k, v in records.items() if k != "cwd"}))
        self.assertFalse(observed(records | request("command", ["crontab", "-l"], 40)))
        self.assertTrue(observed(records | {"effect": kernel("/usr/bin/crontab", 264, 43, a2="ffffff9c")}))

    def test_nonstandard_writer_must_request_same_live_file_and_change_it(self):
        target, image = "/etc/profile.d/feature.sh", "/opt/config-tools/deployer"
        cmd = request("command", ["deployer", target], 7, image=image)
        events = cmd | {"effect": kernel(image, 257, 8, result=3, a2="241"),
                        "path": obj(target, "CREATE", 8)}
        self.assertTrue(observed(events)["path"].review_signals)
        self.assertFalse(observed(events, False))
        self.assertFalse(observed({k: v for k, v in events.items() if k != "command"}))
        for patch in [{"effect": kernel(image, 257, 8, a2="0", result=3)},
                      {"path": obj(target + ".bak", "CREATE", 8)}, {"path": obj(target, "CREATE", 8, "040755")},
                      {"path": obj(target, "PARENT", 8)}, {"effect": kernel(image, 257, 8, result=3, a2="1", session=7)}]:
            self.assertFalse(observed(events | patch))
        self.assertFalse(observed(events | {"again": kernel(image, 257, 9, result=4, a2="1"),
                                            "again-path": obj(target, "NORMAL", 9)}))
        background = request("command", ["deployer", target], 7, image=image, tty="(none)")
        self.assertFalse(observed(background | {"open": kernel(image, 257, 8, result=3, a2="1", tty="(none)"),
                                                "p": obj(target, "NORMAL", 8)}))

    def test_unit_intent_separate_from_successful_enablement(self):
        dest = "/etc/systemd/system/indexer.service"
        edit = request("edit", ["vi", dest], 1, image="/usr/bin/vim.basic", pid=140)
        enable = request("enable", ["systemctl", "enable", "indexer"], 3, pid=170, ppid=125)
        rows = observed(edit | enable)
        self.assertIn("unverified", rows["enable"].review_note)
        self.assertFalse(observed(edit | enable, False))
        for alternate in (["systemctl", "status", "indexer"], ["systemctl", "enable", "other"]):
            self.assertFalse(observed(edit | request("later", alternate, 3, pid=170)))
        self.assertFalse(observed(enable | request("read", ["cat", dest], 2, pid=142)))
        self.assertFalse(observed(enable | edit | request("second", ["nano", dest], 2, pid=142)))
        self.assertFalse(observed(edit | request("later", ["systemctl", "enable", "indexer"], 3, session=33)))
        self.assertFalse(observed(edit | request("later", ["systemctl", "enable", "indexer"], 3,
                                                pid=170, stamp="1760000310.124")))

    def test_registered_temporary_unit_requires_actual_matching_symlink(self):
        name = "indexer.service"
        dest = "/etc/systemd/system/multi-user.target.wants/" + name
        cmd = request("enable", ["systemctl", "enable", "/var/tmp/" + name], 1)
        effect = {"link": kernel("/usr/bin/systemctl", 88, 2),
                  "activation": obj(dest, "CREATE", 2, "0120777")}
        self.assertEqual(observed(cmd | effect, False)["activation"].corroborated_signals[0][0], "TA0003")
        self.assertFalse(observed(cmd))
        for patch in [{"activation": obj(dest, "CREATE", 2)}, {"activation": obj(dest, "NORMAL", 2, "0120777")},
                      {"activation": obj(dest + ".old", "CREATE", 2, "0120777")},
                      {"link": kernel("/usr/bin/systemctl", 88, 2, success="no", result=-17)}]:
            self.assertFalse(observed(cmd | effect | patch))
        self.assertFalse(observed(effect | request("enable", ["systemctl", "enable", name], 1)))
        self.assertFalse(observed(effect | request("enable", ["systemctl", "enable", "/etc/systemd/system/" + name], 1)))


if __name__ == "__main__":
    unittest.main()

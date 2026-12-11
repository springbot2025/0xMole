"""Paired inert account-management and SSH source records."""
import unittest
from datetime import datetime, timezone

from oxmole.event import normalize
from oxmole.linux_account_links import AccountLinkCollector
from test_linux_account_audit import entry, effect, launch


def syslog(seconds, daemon, body):
    stamp = datetime.fromtimestamp(1700000000 + seconds, timezone.utc).isoformat()
    return {"_source_path": "data/endpoint/auth.log", "raw_text": f"{stamp} endpoint {daemon}: {body}"}


def scenario(profile="alias"):
    uid = {"alias": "0", "system": "950", "ordinary": "1001"}[profile]
    options = {"alias": ["-o", "-u", "0"], "system": ["-r", "-M", "-s", "/bin/bash"], "ordinary": []}[profile]
    process, argv = launch("useradd", [*options, "acct_one"], 44, 0, 40)
    return {"launch": process, "argv": argv,
            "created": effect("ADD_USER", 1, 41, 44, "adding user", f'id={uid} acct="acct_one"', "/usr/sbin/useradd"),
            "db": syslog(2, "useradd[44]", f"new user: name=acct_one, UID={uid}, GID=5, home=/home/acct_one, shell=/bin/bash"),
            "auth": syslog(20, "sshd[91]", "Accepted password for acct_one from 192.0.2.7 port 51000 ssh2"),
            "open": syslog(21, "sshd[91]", f"pam_unix(sshd:session): session opened for user acct_one(uid={uid}) by (uid=0)")}


def inspect(records, review=True):
    collector = AccountLinkCollector(review)
    for key, raw in records.items():
        collector.feed(key, normalize(raw), raw)
    results = []
    collector.apply(results)
    return ([r.ident for r in results if r.corroborated_signals],
            [r for r in results if r.review_role in {"account-created", "account-created-and-used"}])


class AccountLinkTests(unittest.TestCase):
    def test_native_user_deletion_breaks_only_the_matching_creation_to_login(self):
        from oxmole.detection import collect, predict

        for operation in ("deleting user", "delete-user", "del-user"):
            for target, uid, result, login_linked in (
                ("acct_one", "0", "success", False),
                ("acct_two", "1012", "success", True),
                ("acct_one", "0", "failed", True),
            ):
                records = scenario()
                deletion = effect("DEL_USER", 7, 91, 182, operation, f'id={uid} acct="{target}"', "/usr/sbin/userdel")
                deletion["raw_text"] = deletion["raw_text"].replace("res=success", "res=" + result)
                records["deletion"] = deletion
                with self.subTest(operation=operation, target=target, result=result):
                    for rows in (records.items(), reversed(records.items())):
                        selected = predict(collect(rows, False))["physical_id_set"]
                        self.assertEqual(selected, ["created"])
                    for order in (records, dict(reversed(records.items()))):
                        _, [root] = inspect(order)
                        self.assertEqual("auth" in root.witnesses, login_linked)
                        self.assertEqual("open" in root.witnesses, login_linked)

    def test_root_alias_and_reversed(self):
        records = scenario()
        for rows in (records, dict(reversed(records.items()))):
            strong, [root] = inspect(rows)
            self.assertEqual(["created"], strong)
            self.assertEqual("account-created-and-used", root.review_role)
            self.assertEqual(set(rows) - {"created"}, set(root.witnesses))
            self.assertEqual((["created"], []), inspect(rows, False))

    def test_deletion_before_a_later_shadow_copy_and_same_millisecond_order(self):
        for seconds, serial, expected in ((1, 45, ["created"]), (1, 39, []), (2, 45, ["created"])):
            records = scenario()
            records["db"] = syslog(3, "useradd[44]", records["db"]["raw_text"].split("]: ")[1])
            records["delete"] = effect("DEL_USER", seconds, serial, 64, "deleting user",
                                       'id=0 acct="acct_one"', "/usr/sbin/userdel")
            with self.subTest(seconds=seconds, serial=serial):
                strong, roots = inspect(records)
                self.assertEqual(strong, expected)
                if roots:
                    self.assertFalse({"db", "auth", "open"}.intersection(roots[0].witnesses))

    def test_maintenance_and_partial_stages(self):
        for profile in ("ordinary", "system", "alias"):
            for absent, role, remote in ((("open", "auth"), "account-created", False), (("open",), "account-created", True),
                                         (("created", "db"), "", False), ((), "account-created-and-used", True)):
                with self.subTest(profile=profile, absent=absent):
                    records = scenario(profile)
                    for key in absent:
                        del records[key]
                    strong, roots = inspect(records)
                    self.assertEqual(["created"] if profile == "alias" and "created" not in absent else [], strong)
                    self.assertEqual([role] if role else [], [r.review_role for r in roots])
                    if roots:
                        self.assertEqual(remote, "accepted authentication" in roots[0].review_note)
                        self.assertFalse(any(t for t, _, _ in roots[0].review_signals))

    def test_native_title_and_shadow(self):
        records = scenario()
        del records["db"]
        self.assertEqual(["created"], inspect(records)[0])
        del records["argv"]
        records["title"] = entry("PROCTITLE", 0, 40, "proctitle=" + b"useradd\0-o\0-u\x000\0acct_one".hex())
        self.assertEqual(["created"], inspect(records)[0])
        records = scenario()
        del records["created"]
        self.assertEqual([], inspect(records)[0])
        records["exited"] = entry("SYSCALL", 4, 47, "arch=c000003e syscall=231 success=yes exit=0 a0=0 pid=44 "
                                  'ppid=24 auid=1005 uid=0 euid=0 tty=pts7 ses=6 exe="/usr/sbin/useradd"')
        self.assertEqual(["db"], inspect(records)[0])
        for old, new in (("a0=0", "a0=1"), ("ses=6", "ses=7"), ("pid=44", "pid=46"), ("pts7", "pts6")):
            modified = dict(records)
            modified["exited"] = dict(modified["exited"], raw_text=modified["exited"]["raw_text"].replace(old, new))
            self.assertEqual([], inspect(modified)[0])

    def test_subject_object_machine_and_ssh_controls(self):
        for key, old, new in (
            ("auth", "Accepted", "Failed"), ("open", "sshd[91]", "sshd[92]"), ("open", "uid=0)", "uid=7)"),
            ("auth", "acct_one", "acct_other"), ("auth", "192.0.2.7", "127.0.0.1"),
            ("launch", "auid=1005", "auid=4294967295"), ("created", "auid=1005", "auid=1006"),
            ("created", "pts/7", "pts/8"), ("db", "UID=0", "UID=200"), ("db", "acct_one", "acct_two"),
            ("created", "ses=6", "ses=7"), ("created", "id=0", "id=200"), ("auth", " endpoint ", " endpoint.other "),
            ("argv", "acct_one", "acct_other"), ("created", "res=success", "res=failed"),
        ):
            with self.subTest(key=key, old=old):
                records = scenario()
                records[key]["raw_text"] = records[key]["raw_text"].replace(old, new)
                strong, roots = inspect(records)
                self.assertEqual(["created"] if key in {"open", "auth"} else [], strong)
                if key in {"open", "auth"}:
                    self.assertNotIn(key, roots[0].witnesses)
        for key in ("open", "auth", "launch", "argv"):
            records = scenario()
            records[key]["boot_id"] = "a" * 32
            strong, roots = inspect(records)
            self.assertEqual(["created"] if key in {"open", "auth"} else [], strong)
            if roots:
                self.assertNotIn(key, roots[0].witnesses)
            records[key].pop("boot_id")
            records[key]["_source_path"] = records[key]["_source_path"].replace("endpoint", "other")
            strong, roots = inspect(records)
            self.assertEqual(["created"] if key in {"open", "auth"} else [], strong)
            if roots:
                self.assertNotIn(key, roots[0].witnesses)

    def test_reuse_conflicts_and_boundaries(self):
        for change in ("delete", "rename", "recreated", "reuse", "repeat", "order", "time", "auth-pid", "argv", "db-failure"):
            rows = scenario()
            with self.subTest(change=change):
                if change == "delete":
                    rows["delete"] = syslog(10, "userdel[36]", "delete user 'acct_one'")
                elif change == "rename":
                    rows["rename"] = effect("USER_MGMT", 5, 92, 55, "changing-name", 'acct="acct_one"', "/usr/sbin/usermod")
                elif change == "recreated":
                    rows["repeat"] = effect("ADD_USER", 8, 93, 55, "adding user", 'acct="acct_one"', "/usr/sbin/useradd")
                elif change == "reuse":
                    rows["launch2"], rows["args2"] = launch("useradd", ["acct_other"], 44, 1, 42)
                elif change == "repeat":
                    rows["copy"] = dict(rows["created"])
                elif change == "argv":
                    rows["title"] = entry("PROCTITLE", 0, 40, "proctitle=" + b"useradd\x00acct_other".hex())
                elif change == "db-failure":
                    rows["fail"] = syslog(4, "useradd[44]", "failed adding user 'acct_one', exit code: 1")
                elif change == "auth-pid":
                    rows["other"] = syslog(19, "sshd[91]", "Accepted password for guest from 192.0.2.8 port 61001 ssh2")
                else:
                    when = 1 if change == "order" else 1000
                    rows["auth"] = syslog(when, "sshd[91]", rows["auth"]["raw_text"].split("]: ")[1])
                strong, roots = inspect(rows)
                if change in {"delete", "rename", "recreated", "order", "time", "auth-pid"}:
                    self.assertEqual(["created"], strong)
                    self.assertFalse({"auth", "open"}.intersection(roots[0].witnesses))
                else:
                    self.assertEqual([], strong)

    def test_sudo_shadow_ssh_and_rfc5424(self):
        regular = scenario()
        for key in ("launch", "argv", "created"):
            del regular[key]
        regular["sudo"] = syslog(0, "sudo[24]", "operator : TTY=pts/4 ; PWD=/var/tmp ; USER=root ; COMMAND=/usr/sbin/useradd -o -u 0 acct_one")
        strong, [root] = inspect(regular)
        self.assertEqual([], strong)
        self.assertIn("child process identity is unknown", root.review_note)
        self.assertEqual("account-created-and-used", root.review_role)
        self.assertEqual({"auth", "open", "sudo"}, set(root.witnesses))
        rfc = {}
        for key, item in regular.items():
            stamp, host, msg = item["raw_text"].split(" ", 2)
            sender, body = msg.split("]: ", 1)
            app, pid = sender.split("[")
            rfc[key] = dict(item, raw_text=f'<34>1 {stamp} {host} {app} {pid} ID47 [example@123 k="v"] {body}')
        self.assertEqual("account-created-and-used", inspect(rfc)[1][0].review_role)
        for key in ("repeat", "conflict", "remove", "wrong-shell", "noscope"):
            rows = dict(regular)
            if key == "repeat":
                rows["replay"] = regular["sudo"]
            elif key == "conflict":
                rows["replay"] = dict(regular["sudo"], raw_text=regular["sudo"]["raw_text"].replace("operator", "worker"))
            elif key == "remove":
                rows["deleted"] = syslog(8, "userdel[166]", "delete user 'acct_one'")
            elif key == "wrong-shell":
                rows["sudo"] = dict(regular["sudo"], raw_text=regular["sudo"]["raw_text"].replace("-o", "-s /bin/zsh -o"))
            else:
                rows["sudo"] = dict(regular["sudo"], raw_text=regular["sudo"]["raw_text"].replace("+00:00", ""))
            with self.subTest(key=key):
                self.assertEqual(([], []), inspect(rows))

    def test_direct_root_maintenance_remains_review_only(self):
        records = scenario("ordinary")
        for raw in records.values():
            raw["raw_text"] = raw["raw_text"].replace("auid=1005", "auid=0")
        strong, [root] = inspect(records)
        self.assertEqual([], strong)
        self.assertEqual("account-created-and-used", root.review_role)

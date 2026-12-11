"""Independent native effects and scoped process lifetimes for account attribution."""

import copy
import unittest

from test_linux_account_audit import entry
from test_native_linux_audit import execve

from oxmole.event import normalize
from oxmole.linux_account_links import AccountLinkCollector
from oxmole.linux_account_origin import AccountOriginCollector
from oxmole.native_linux_audit import NativeAuditCollector


def process(image, pid, ppid, seq, call=59, result=0, flags="0", success="yes"):
    return entry(
        "SYSCALL",
        seq,
        seq,
        f"arch=c000003e syscall={call} success={success} exit={result} a0={flags} a1=0 a2=0 "
        f'pid={pid} ppid={ppid} uid=0 euid=0 auid=1005 ses=6 tty=pts7 exe="{image}"',
    )


def argv(args, seq):
    return entry("EXECVE", seq, seq, execve(args)["raw_text"].split("): ", 1)[1])


def path(seq, name, kind):
    return entry("PATH", seq, seq, f'item=0 name="{name}" nametype={kind} mode=0100600')


def scenario():
    shell = "/usr/bin/bash"
    return {
        "shell": process(shell, 40, 28, 1),
        "read-child": process(shell, 40, 28, 2, 57, 41),
        "read-launch": process("/usr/bin/head", 41, 40, 3),
        "read-request": argv(["head", "-n", "3", "/etc/shadow"], 3),
        "read-effect": process("/usr/bin/head", 41, 40, 4, 257, 5),
        "read-path": path(4, "/etc/shadow", "NORMAL"),
        "rm-child": process(shell, 40, 28, 5, 57, 42),
        "rm-launch": process("/usr/bin/rm", 42, 40, 6),
        "rm-request": argv(["rm", "-rf", "/var/backups"], 6),
        "rm-effect": process("/usr/bin/rm", 42, 40, 7, 87, 0),
        "rm-path": path(7, "/var/backups/snapshot-x", "DELETE"),
        "acct-child": process(shell, 40, 28, 12, 57, 43),
        "acct-launch": process("/usr/sbin/useradd", 43, 40, 13),
        "acct-request": argv(["useradd", "-m", "account_x"], 13),
        "acct-result": entry(
            "ADD_USER",
            14,
            14,
            "pid=43 uid=0 auid=1005 ses=6 msg='op=adding user id=1500 "
            'acct="account_x" exe="/usr/sbin/useradd" hostname=endpoint addr=? terminal=pts/7 res=success\'',
        ),
    }


def inspect(records, review):
    detector = AccountOriginCollector()
    accounts = AccountLinkCollector(review)
    native = NativeAuditCollector(review)
    for ident, raw in records.items():
        event = normalize(raw)
        detector.feed(ident, event, raw)
        accounts.feed(ident, event, raw)
        native.feed(ident, event, raw)
    rows = []
    native.apply(rows)
    accounts.apply(rows)
    detector.apply(rows, accounts, native, review)
    return {p.ident: p for p in rows}


def tagged(rows):
    return {
        r.ident
        for r in rows.values()
        if any(
            t == "TA0003" and reason.startswith("account-created-after-")
            for t, _, reason in r.corroborated_signals
        )
    }


class AccountOriginTests(unittest.TestCase):
    def test_normal_entry_preserves_distinct_physical_and_tactic_evidence(self):
        from oxmole.detection import Timeline, collect, predict
        from oxmole.investigation_tools import InvestigationTools

        full = scenario()
        rows = collect(full.items(), True)
        lookup = InvestigationTools(rows, Timeline(rows))
        index = next(i for i, r in enumerate(rows) if r.ident == "acct-result")
        self.assertEqual(
            {"read-path", "read-effect", "rm-path", "rm-effect"},
            {rows[i].ident for i in lookup.account_origins(index)},
        )
        self.assertEqual(["acct-result"], predict(collect(full.items()))["ta_physical_ids"]["TA0003"])
        for case in ("no-credential-fork", "clone-thread", "clone-parent", "scope", "unknown-source-image"):
            data = dict(full)
            if case == "no-credential-fork":
                del data["read-child"]
            elif case in {"clone-thread", "clone-parent"}:
                data["acct-child"] = process(
                    "/usr/bin/bash", 40, 28, 12, 56, 43, flags="10000" if case == "clone-thread" else "8000"
                )
            elif case == "scope":
                data["read-child"] = dict(
                    full["read-child"], raw_text="node=endpoint.other " + full["read-child"]["raw_text"]
                )
            else:
                data["unknown"] = process("/usr/bin/dash", 40, 28, 9, 57, 66)
            with self.subTest(case=case):
                rows = collect(data.items(), True)
                self.assertFalse(any(r.account_origin_ids for r in rows))
                self.assertNotIn("TA0003", predict(collect(data.items()))["ta_physical_ids"])

    def test_two_confirmed_effects_from_distinct_verified_children(self):
        records = scenario()
        for source in (records, dict(reversed(records.items()))):
            for review in (False, True):
                rows = inspect(source, review)
                self.assertEqual({"acct-result"}, tagged(rows))
                if review:
                    edges = dict(rows["acct-result"].account_links)
                    self.assertEqual("independent-credential-file-open", edges["read-path"])
                    self.assertEqual("independent-backup-entry-deleted", edges["rm-effect"])
                    self.assertEqual("kernel-recorded-account-child", edges["acct-child"])
                    self.assertEqual("recorded-parent-with-kernel-fork", edges["shell"])

    def test_separate_session_missing_effect_failed_or_unrelated_child(self):
        for key, old, new in (
            ("rm-effect", "success=yes exit=0", "success=no exit=-13"),
            ("read-effect", "/usr/bin/head", "/usr/bin/other"),
            ("rm-launch", "ppid=40", "ppid=99"),
            ("read-launch", "tty=pts7", "tty=pts8"),
            ("rm-child", "exit=42", "exit=99"),
            ("acct-child", "pid=40 ", "pid=5 "),
            ("acct-child", "exit=43", "exit=40"),
            ("acct-result", "ses=6", "ses=7"),
            ("acct-request", "account_x", "different_user"),
            ("acct-result", "res=success", "res=failed"),
        ):
            with self.subTest(key=key, old=old):
                records = scenario()
                records[key]["raw_text"] = records[key]["raw_text"].replace(old, new)
                self.assertFalse(tagged(inspect(records, False)))
        for key in ("read-child", "rm-child", "acct-child", "read-effect", "rm-path", "acct-result"):
            records = scenario()
            del records[key]
            self.assertFalse(tagged(inspect(records, False)))

    def test_parent_exit_reexec_reuse_and_audit_domains(self):
        for key in (
            "parent-exit",
            "parent-reexec",
            "child-reused",
            "child-exit",
            "duplicate-fork",
            "different-boot",
            "unknown-login",
            "no-parent",
        ):
            records = scenario()
            if key == "parent-exit":
                records["exited"] = process("/usr/bin/bash", 40, 28, 9, 231)
            elif key == "parent-reexec":
                records["reexec"] = process("/usr/bin/bash", 40, 28, 9)
            elif key == "child-reused":
                records["other-fork"] = process("/usr/bin/dash", 105, 9, 10, 57, 43)
            elif key == "child-exit":
                records["exited"] = process("/usr/sbin/useradd", 43, 40, 13, 231)
            elif key == "duplicate-fork":
                records["copy"] = copy.deepcopy(records["acct-child"])
            elif key == "different-boot":
                records["acct-child"]["boot_id"] = "a" * 32
            elif key == "unknown-login":
                for raw in records.values():
                    raw["raw_text"] = (
                        raw["raw_text"].replace("auid=1005", "auid=4294967295").replace("ses=6", "ses=4294967295")
                    )
            else:
                del records["shell"]
            with self.subTest(key=key):
                self.assertFalse(tagged(inspect(records, True)))

    def test_unrelated_admin_and_observed_parent_only(self):
        logs = {k: v for k, v in scenario().items() if k.startswith("acct") or k == "shell"}
        del logs["acct-child"]
        rows = inspect(logs, True)
        self.assertFalse(tagged(rows))
        self.assertEqual("earlier-exec-matches-reported-ppid", dict(rows["acct-result"].account_links)["shell"])
        self.assertNotIn("acct-child", dict(rows["acct-result"].account_links))
        del logs["shell"]
        self.assertFalse(
            any(
                r.account_links and any("parent" in t for _, t in r.account_links)
                for r in inspect(logs, True).values()
            )
        )

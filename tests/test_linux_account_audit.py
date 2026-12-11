"""Inert native audit records exercising account/source attribution."""

import copy
import unittest

from oxmole.event import normalize
from oxmole.linux_account_audit import AccountAuditCollector


def entry(kind, seconds, serial, body):
    return {
        "_source_path": "data/endpoint/audit/audit.log",
        "raw_text": f"type={kind} msg=audit({1700000000 + seconds}.020:{serial}): {body}",
    }


def launch(tool, args, pid, seconds, serial):
    path = ("/usr/bin/" if tool in {"passwd", "gpasswd"} else "/usr/sbin/") + tool
    return (
        entry(
            "SYSCALL",
            seconds,
            serial,
            f"arch=c000003e syscall=59 success=yes exit=0 pid={pid} ppid=24 "
            f'auid=1005 uid=0 euid=0 tty=pts7 ses=6 exe="{path}"',
        ),
        entry(
            "EXECVE",
            seconds,
            serial,
            "argc="
            + str(len(args) + 1)
            + " "
            + " ".join(f'a{i}="{a}"' for i, a in enumerate([tool, *args])),
        ),
    )


def effect(kind, seconds, serial, pid, operation, fields, path):
    return entry(
        kind,
        seconds,
        serial,
        f"pid={pid} uid=0 auid=1005 ses=6 "
        f"msg='op={operation} {fields} exe=\"{path}\" hostname=box addr=? terminal=pts/7 res=success'",
    )


def example(extra=None):
    proc, argv = launch(
        "useradd", extra or ["-r", "-M", "-s", "/bin/zsh", "service_user"], 44, 0, 80
    )
    passwd, operand = launch("passwd", ["service_user"], 170, 400, 120)
    return {
        "process": proc,
        "args": argv,
        "effect": effect(
            "ADD_USER", 0, 81, 44, "adding user", "id=992", "/usr/sbin/useradd"
        ),
        "passwd": passwd,
        "operand": operand,
        "credential": effect(
            "USER_CHAUTHTOK",
            406,
            129,
            170,
            "PAM:chauthtok",
            'acct="service_user"',
            "/usr/bin/passwd",
        ),
    }


def inspect(lines, review=True):
    audit = AccountAuditCollector(review)
    for k, row in lines.items():
        audit.feed(k, normalize(row), row)
    results = []
    audit.apply(results)
    return {r.ident for r in results if r.corroborated_signals}, {
        r.ident for r in results if r.review_signals
    }


class AccountAuditTest(unittest.TestCase):
    def test_confirmed_change_marks_only_success_record(self):
        logs = example()
        self.assertEqual(({"effect"}, {"effect"}), inspect(logs))
        self.assertEqual(
            ({"effect"}, set()), inspect(dict(reversed(list(logs.items()))), False)
        )
        logs["effect"]["raw_text"] = logs["effect"]["raw_text"].replace(
            "op=adding user id=992", 'op=add-user acct="service_user"'
        )
        self.assertEqual(({"effect"}, {"effect"}), inspect(logs))

    def test_missing_outcome_or_command_never_proves_change(self):
        for k in example():
            with self.subTest(k=k):
                logs = example()
                del logs[k]
                self.assertEqual(
                    (
                        set(),
                        {"effect"}
                        if k in {"passwd", "operand", "credential"}
                        else set(),
                    ),
                    inspect(logs),
                )

    def test_mismatched_operator_or_object(self):
        for key, old, new in (
            ("credential", "auid=1005", "auid=1006"),
            ("credential", "ses=6", "ses=7"),
            ("credential", "pts/7", "pts/9"),
            ("effect", "pid=44", "pid=45"),
            ("credential", 'acct="service_user"', 'acct="service_user2"'),
            ("args", '"service_user"', '"other"'),
            ("process", "euid=0", "euid=1005"),
            ("credential", "res=success", "res=failed"),
            ("effect", "res=success", "res=failed"),
            ("effect", "uid=0 auid", "uid=1006 auid"),
            ("effect", "pid=44", "pid=44 pid=44"),
            ("effect", "id=992", 'acct="other"'),
            ("credential", "1700000406", "1700001200"),
        ):
            with self.subTest(key=key, old=old, new=new):
                logs = example()
                logs[key]["raw_text"] = logs[key]["raw_text"].replace(old, new)
                self.assertEqual(set(), inspect(logs)[0])

    def test_ambiguous_or_reused_identity(self):
        for flag in (
            "swapped_host",
            "boot",
            "node",
            "duplicate",
            "recreated",
            "deleted",
            "reuse",
            "conflicting_result",
        ):
            with self.subTest(flag=flag):
                logs = example()
                if flag == "swapped_host":
                    logs["credential"]["_source_path"] = "data/another/audit.log"
                elif flag == "node":
                    logs["credential"]["raw_text"] = (
                        "node=another " + logs["credential"]["raw_text"]
                    )
                elif flag == "boot":
                    logs["credential"]["boot_id"] = "a" * 32
                elif flag == "reuse":
                    logs["second-process"], logs["second-args"] = launch(
                        "passwd", ["other"], 170, 403, 122
                    )
                elif flag == "recreated":
                    logs["recreated"] = effect(
                        "ADD_USER",
                        20,
                        90,
                        52,
                        "add-user",
                        'acct="service_user"',
                        "/usr/sbin/useradd",
                    )
                    logs["recreated"]["raw_text"] = logs["recreated"][
                        "raw_text"
                    ].replace("auid=1005", "auid=1006")
                elif flag == "deleted":
                    logs["deleted"] = effect(
                        "DEL_USER",
                        20,
                        92,
                        53,
                        "delete-user",
                        'acct="service_user"',
                        "/usr/sbin/userdel",
                    )
                else:
                    logs["copy"] = copy.deepcopy(logs["effect"])
                    if flag == "conflicting_result":
                        logs["copy"]["raw_text"] = logs["copy"]["raw_text"].replace(
                            "res=success", "res=failed"
                        )
                self.assertEqual(set(), inspect(logs)[0])
                self.assertEqual(set(), inspect(dict(reversed(list(logs.items()))))[0])

    def test_ordinary_provisioning_and_password_maintenance(self):
        for options in (
            ["service_user"],
            ["-r", "-M", "-s", "/usr/sbin/nologin", "service_user"],
            ["-M", "-s", "/bin/bash", "service_user"],
            ["-r", "-s", "/bin/bash", "service_user"],
            ["-rM", "-s", "/bin/bash", "-u", "990", "service_user"],
        ):
            self.assertEqual((set(), set()), inspect(example(options)))
        logs = example()
        for row in logs.values():
            row["raw_text"] = row["raw_text"].replace("auid=1005", "auid=4294967295")
        self.assertEqual((set(), set()), inspect(logs))

    def test_confirmed_group_membership_remains_review_only(self):
        for tool, args, path in (
            ("gpasswd", ["-a", "operator", "wheel"], "/usr/bin/gpasswd"),
            ("usermod", ["-aG", "wheel", "operator"], "/usr/sbin/usermod"),
        ):
            p, a = launch(tool, args, 39, 0, 40)
            result = effect(
                "USER_MGMT",
                2,
                42,
                39,
                "add-user-to-group",
                'grp="wheel" acct="operator"',
                path,
            )
            logs = {"p": p, "a": a, "changed": result}
            self.assertEqual((set(), {"changed"}), inspect(logs))
            self.assertEqual((set(), set()), inspect(logs, False))
            for change in ('grp="audio"', 'grp="sudo"', 'grp="wheel" grp="wheel"'):
                corrupted = copy.deepcopy(logs)
                corrupted["changed"]["raw_text"] = corrupted["changed"][
                    "raw_text"
                ].replace('grp="wheel"', change)
                self.assertEqual((set(), set()), inspect(corrupted))
            logs["changed"]["raw_text"] = logs["changed"]["raw_text"].replace(
                "add-user-to-group", "delete-user-from-group"
            )
            self.assertEqual((set(), set()), inspect(logs))

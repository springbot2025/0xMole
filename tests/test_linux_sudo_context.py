"""Cross-source evidence tests. The inputs are event records only."""

import copy
import unittest
from datetime import UTC, datetime

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.linux_sudo_context import (
    refine_sudo_operations,
    sudo_operation_fact,
)


def operation(
    offset,
    tool,
    args,
    *,
    sensor="collector",
    host="desk",
    owner="operator",
    cwd="/home/operator",
    tty="pts/4",
):
    stamp = 1_700_000_000 + offset
    iso = datetime.fromtimestamp(stamp, UTC).isoformat()
    command = " ".join(("/usr/bin/" + tool, *args))
    return (
        {
            "_source_path": f"data/{sensor}/auth.log",
            "raw_text": f"{iso} {host} sudo: {owner} : TTY={tty} ; PWD={cwd} ; USER=root ; COMMAND={command}",
        },
        {
            "_source_path": f"data/{sensor}/ecar.json",
            "timestamp_ms": (stamp + 0.2) * 1000,
            "hostname": host,
            "object": "process",
            "action": "create",
            "pid": 600,
            "principal": "root",
            "properties": {
                "cwd": cwd,
                "image_path": "/usr/bin/" + tool,
                "command_line": command,
            },
        },
    )


def evaluate(records, review=True):
    facts = []
    for ident, record in records.items():
        event = normalize(record)
        fact = sudo_operation_fact(event, record, review)
        if fact:
            row = Observation(
                ident,
                event.timestamp,
                event.source,
                event.host,
                "",
                ("", ""),
                (),
                (),
                [],
            )
            facts.append((row, fact))
    refine_sudo_operations(facts, review)
    return (
        {r.ident for r, _ in facts if r.corroborated_signals},
        {r.ident for r, _ in facts if r.review_signals},
    )


def backdate(target="/etc/active.conf"):
    grant, child = operation(0, "touch", ("-m", "-t", "198001010000", target))
    check, checked = operation(8, "ls", ("-lh", target))
    return {"grant": grant, "child": child, "check": check, "checked": checked}


class SudoAuditTest(unittest.TestCase):
    def test_same_interactive_operator_exact_target(self):
        logs = backdate()
        self.assertEqual(({"grant", "child"}, set()), evaluate(logs))
        self.assertEqual(evaluate(logs), evaluate(dict(reversed(list(logs.items())))))
        self.assertEqual(evaluate(logs), evaluate(logs, False))

    def test_grant_alone_or_unconfirmed_child_never_marks_an_operation(self):
        for field in ("grant", "child", "check", "checked"):
            logs = backdate()
            logs.pop(field)
            self.assertEqual(set(), evaluate(logs)[0])
        for field, value in (("principal", "operator"), ("action", "execute_attempt")):
            logs = backdate()
            logs["child"][field] = value
            self.assertEqual((set(), set()), evaluate(logs))

    def test_scoped_user_host_and_ordered_target_check(self):
        for change in (
            "different_host",
            "different_user",
            "different_tty",
            "different_case",
            "different_dir",
            "different_sensor",
            "late",
            "ambiguous_process",
            "ambiguous_request",
            "sender_conflict",
            "exit_failure",
        ):
            with self.subTest(change=change):
                logs = backdate()
                if change == "different_host":
                    logs["child"]["hostname"] = "another"
                elif change == "different_user":
                    logs["check"]["raw_text"] = logs["check"]["raw_text"].replace(
                        "operator :", "admin :"
                    )
                elif change == "different_tty":
                    logs["check"]["raw_text"] = logs["check"]["raw_text"].replace(
                        "pts/4", "pts/5"
                    )
                elif change == "different_case":
                    for item in (logs["check"], logs["checked"]["properties"]):
                        key = "raw_text" if "raw_text" in item else "command_line"
                        item[key] = item[key].replace("active.conf", "Active.conf")
                elif change == "different_dir":
                    logs["child"]["properties"]["cwd"] = "/"
                elif change == "different_sensor":
                    logs["child"]["_source_path"] = "data/relay/ecar.json"
                elif change == "late":
                    logs["checked"]["timestamp_ms"] += 4000
                elif change == "ambiguous_process":
                    logs["duplicate"] = copy.deepcopy(logs["child"])
                elif change == "ambiguous_request":
                    logs["duplicate"] = copy.deepcopy(logs["grant"])
                elif change == "sender_conflict":
                    for key in ("child", "checked"):
                        logs[key]["hostname"] = "collector"
                    logs["rogue"] = operation(
                        928, "ls", ("-l", "/etc/other"), host="router"
                    )[0]
                elif change == "exit_failure":
                    logs["child"]["properties"]["result"] = "failure"
                self.assertEqual(set(), evaluate(logs)[0])

    def test_normal_deployment_and_clock_dates(self):
        for path in (
            "/tmp/build/artifact",
            "/home/operator/build/artifact",
            "/var/cache/archive",
        ):
            self.assertEqual((set(), set()), evaluate(backdate(path)))
        for date in ("202301010000", "198002310000", "tomorrow"):
            logs = backdate()
            for item, key in (
                (logs["grant"], "raw_text"),
                (logs["child"]["properties"], "command_line"),
            ):
                item[key] = item[key].replace("198001010000", date)
            self.assertEqual((set(), set()), evaluate(logs))

    def test_inventory_is_review_only(self):
        rows = {}
        for i, (tool, args) in enumerate(
            (("uname", ("-r",)), ("cat", ("/etc/os-release",)), ("ip", ("addr",)))
        ):
            rows[f"{i}g"], rows[f"{i}e"] = operation(5 * i, tool, args)
        self.assertEqual((set(), {"2e"}), evaluate(rows))
        self.assertEqual((set(), set()), evaluate(rows, False))

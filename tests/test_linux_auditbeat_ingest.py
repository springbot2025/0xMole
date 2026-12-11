"""Native Auditbeat mapping keeps the observed outcome and the identity of the source row."""

import copy
import unittest

from oxmole.linux_auditbeat import auditbeat_ecar


def audit():
    return {
        "_source_path": "data/box/auditbeat.ndjson",
        "@timestamp": "2021-02-03T04:05:06.789Z",
        "host": {"name": "Box.Example", "boot_id": "run1"},
        "user": {"name": "UserB"},
        "event": {"module": "auditd", "action": "opened-file", "outcome": "success"},
        "auditd": {
            "sequence": 123,
            "result": "success",
            "data": {"syscall": "openat", "a2": "0"},
            "paths": [
                {"name": "/etc", "nametype": "PARENT"},
                {"name": "/etc/SomeFile", "nametype": "NORMAL"},
            ],
        },
        "process": {
            "pid": 42,
            "parent": {"pid": 25},
            "working_directory": "/home/UserB",
            "title": "old title",
            "args": ["test-utility", "arg one"],
            "executable": "/usr/bin/test-utility",
        },
    }


class AuditbeatIngestTest(unittest.TestCase):
    def test_preserves_source_case_pids_and_actual_argv(self):
        row = audit()
        before = copy.deepcopy(row)
        result = auditbeat_ecar(row)
        self.assertEqual(before, row)
        self.assertEqual(
            ("box.example", "UserB", 42, 25, row["_source_path"], 1612325106789),
            tuple(
                result[k]
                for k in (
                    "hostname",
                    "principal",
                    "pid",
                    "ppid",
                    "_source_path",
                    "timestamp_ms",
                )
            ),
        )
        props = result["properties"]
        self.assertEqual(
            ("/etc/SomeFile", "/home/UserB", "read-only", "test-utility 'arg one'"),
            tuple(
                props[k]
                for k in ("file_path", "cwd", "file_access_mode", "command_line")
            ),
        )

    def test_dotted_aliases_match_and_disagreements_abstain(self):
        row = audit()
        expected = auditbeat_ecar(row)
        for p in ("event", "host", "process", "auditd"):
            for k, v in row.pop(p).items():
                row[f"{p}.{k}"] = v
        self.assertEqual(expected, auditbeat_ecar(row))
        row["auditd.data.a2"] = "2"
        self.assertIsNone(auditbeat_ecar(row))

    def test_rejects_ambiguous_source_and_results(self):
        for path, value in (
            (("event", "outcome"), "failure"),
            (("event", "module"), "filebeat"),
            (("auditd", "sequence"), -2),
            (("host", "name"), "/"),
            (("@timestamp",), "2025-03-22T13:14:15"),
        ):
            row = audit()
            if len(path) == 2:
                row[path[0]][path[1]] = value
            else:
                row[path[0]] = value
            self.assertIsNone(auditbeat_ecar(row))

    def test_unknown_path_flag_or_result_never_establishes_access(self):
        row = audit()
        row["auditd"]["data"]["a2"] = "200000"
        self.assertNotIn("file_access_mode", auditbeat_ecar(row)["properties"])
        row["auditd"]["paths"].append({"name": "/etc/Other", "nametype": "NORMAL"})
        self.assertNotIn("file_path", auditbeat_ecar(row)["properties"])
        row["event"]["outcome"] = row["auditd"]["result"] = "failure"
        self.assertEqual("open_attempt", auditbeat_ecar(row)["action"])
        row["auditd"]["data"]["syscall"] = "openat2"
        self.assertNotIn("file_access_mode", auditbeat_ecar(row)["properties"])

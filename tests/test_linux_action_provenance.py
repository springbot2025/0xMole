import copy
import unittest

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.linux_operation_context import linux_operation_fact, refine_linux_operations
from test_linux_operation_context import endpoint


def observe(records, review=True):
    pairs = []
    for ident, raw in records.items():
        event = normalize(raw)
        if fact := linux_operation_fact(event, raw, review):
            row = Observation(ident, event.timestamp, event.source, event.host, event.object_type,
                              (event.image, event.target), (), (), [])
            pairs.append((row, fact))
    refine_linux_operations(pairs, review)
    return {row.ident: row for row, _ in pairs}


class LinuxActionProvenance(unittest.TestCase):
    def test_account_index_requires_distinct_prior_credential_provider_operation(self):
        args = {"command_line": "pdbedit -Lw", "ppid": 101}
        provider = endpoint(.2, 72, "/usr/bin/pdbedit", 205,
                            file_path="/var/lib/samba/private/passdb.tdb", **args)
        index = endpoint(.4, 72, "/usr/bin/pdbedit", 205, file_path="/etc/passwd", **args)
        records = {"index": index, "provider": provider}
        self.assertEqual(observe(records, False)["index"].corroborated_signals[0][0], "TA0007")
        self.assertFalse(observe({"index": index})["index"].corroborated_signals)
        for key, change, nested in (
                ("pid", 206, False), ("ppid", 107, False), ("hostname", "alpha.other.example", False),
                ("principal", "OPERATOR", False), ("boot_id", "other-boot", True),
                ("session_id", "73", True), ("command_line", "pdbedit -Lvw", True),
                ("timestamp_ms", index["timestamp_ms"] + 1000, False)):
            wrong = copy.deepcopy(provider)
            (wrong["properties"] if nested else wrong)[key] = change
            with self.subTest(key=key):
                self.assertFalse(observe({"index": index, "provider": wrong})["index"].corroborated_signals)

    def test_reads_do_not_establish_transfer_or_malice_without_verified_child(self):
        fork = endpoint(5, 24, "/usr/sbin/sshd", 100, "audit", "clone", syscall="clone", audit_exit="202")
        read = endpoint(6, 24, "/usr/bin/scp", 202, ppid=100, file_path="/root/report.xlsx")
        rows = observe({"fork": fork, "read": read})
        self.assertEqual(rows["read"].review_signals[0][0], "TA0009")
        self.assertEqual(rows["read"].witnesses, ("fork",))
        self.assertFalse(rows["read"].corroborated_signals)
        self.assertFalse(observe({"fork": fork, "read": read}, False)["read"].review_signals)
        for key, value, nested in (("audit_exit", "203", True), ("session_id", "25", True),
                                   ("pid", 105, False), ("outcome", "failure", True),
                                   ("timestamp_ms", read["timestamp_ms"] + 1, False)):
            wrong = copy.deepcopy(fork)
            (wrong["properties"] if nested else wrong)[key] = value
            self.assertFalse(observe({"fork": wrong, "read": read})["read"].review_signals)
        self.assertFalse(observe({"fork": fork, "duplicate": fork, "read": read})["read"].review_signals)

    def test_directory_discovery_witnesses_preserve_parent_and_child_roles(self):
        records = {
            "remote": endpoint(1, 32, "/usr/sbin/sshd", 100, "user_session", "start", src_ip="192.0.2.1"),
            "ssh-fork": endpoint(2, 32, "/usr/sbin/sshd", 100, "audit", "clone", syscall="clone", audit_exit="202"),
            "db": endpoint(3, 32, "/usr/bin/python3", 202, ppid=100, file_path="/var/lib/samba/private/sam.ldb"),
            "tool-fork": endpoint(3.2, 32, "/usr/bin/python3", 202, "audit", "fork", ppid=100,
                                  syscall="fork", audit_exit="206"),
            "cmd": endpoint(3.4, 32, "/usr/bin/python3", 206, "audit", "close", ppid=202,
                            command_line="/usr/bin/python3 /usr/bin/samba-tool group list"),
        }
        rows = observe(records)
        self.assertEqual(set(rows["db"].witnesses), {"remote", "ssh-fork", "tool-fork", "cmd"})
        self.assertFalse(rows["db"].corroborated_signals)
        records["tool-fork"]["properties"]["audit_exit"] = "207"
        self.assertFalse(observe(records)["db"].review_signals)

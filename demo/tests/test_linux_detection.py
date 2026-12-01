from dataclasses import replace
import unittest

from submission_agent.correlation import EvidenceIndex
from submission_agent.detection import analyze
from submission_agent.detection.linux import linux_process_exit, linux_tls_anchor
from submission_agent.domain import Event


def event(physical_id, seconds=0, *, kind="process", host="linux.example"):
    return Event(physical_id, "data/events", 1, f"2024-01-01T00:00:{seconds:02d}Z",
                 host, f"{host}:guid", None, kind, None, None,
                 {"Image": "/usr/bin/example", "SourceType": "ecar", "User": "local-user"})


class LinuxLifecycleTests(unittest.TestCase):
    def test_local_launch_needs_same_shell_account_and_distinct_nearby_program(self):
        first = replace(event("first"), parent_process_key="linux.example:sh", raw={
            "Image": "/usr/local/bin/tool-a", "ParentImage": "/bin/bash", "User": "operator", "SourceType": "ecar"})
        second = replace(first, physical_id="second", process_key="linux.example:other",
                         raw={**first.raw, "Image": "/usr/local/bin/tool-b"})
        self.assertEqual(analyze([first, second], [])["prediction"]["physical_id_set"], ["first", "second"])
        for unrelated in (replace(second, parent_process_key="linux.example:another-shell"),
                          replace(second, raw={**second.raw, "User": "other"}),
                          replace(second, raw={**second.raw, "Image": "/tmp/go-build-cache/main"}),
                          replace(second, raw=first.raw),
                          replace(second, timestamp="2024-01-01T03:00:00Z")):
            self.assertEqual(analyze([first, unrelated], [])["prediction"]["physical_id_set"], [])

    def test_syslog_login_needs_a_matching_independent_audit_to_be_mandatory(self):
        first = replace(event("first", 5), parent_process_key="linux.example:sh", raw={
            "Image": "/usr/local/bin/a", "ParentImage": "/bin/bash", "User": "operator",
            "SourceType": "ecar", "SessionId": "7"})
        second = replace(first, physical_id="second", process_key="linux.example:other",
                         raw={**first.raw, "Image": "/usr/local/bin/b"})
        syslog = replace(event("syslog", 2, kind="session"), raw={
            "SourceType": "syslog", "User": "operator", "SessionType": "open", "SessionId": "7"})
        audit = replace(event("audit", 1, kind="session"), raw={
            "SourceType": "ecar", "User": "operator", "action": "LOGIN", "SessionId": "7"})
        events = [first, second, syslog]
        self.assertNotIn("syslog", analyze(events, [])["selection"]["mandatory_ids"])
        self.assertEqual(analyze([*events, audit], [])["selection"]["mandatory_ids"], ["audit", "syslog"])
        other = replace(audit, raw={**audit.raw, "SessionId": "8"})
        self.assertNotIn("syslog", analyze([*events, other], [])["selection"]["mandatory_ids"])

    def test_exit_uses_exact_instance_and_first_lifecycle_boundary(self):
        started = event("start")
        exited = event("exit", 2, kind="process_exit")
        remote = event("remote", 1, kind="process_exit", host="other.example")
        self.assertIs(linux_process_exit(started, EvidenceIndex([remote, exited, started])), exited)
        reused = event("reuse", 1)
        self.assertIsNone(linux_process_exit(started, EvidenceIndex([reused, exited, started])))

    def test_mismatched_image_or_account_is_not_exit_evidence(self):
        started = event("start")
        exited = event("exit", 2, kind="process_exit")
        for field, value in (("Image", "/usr/bin/other"), ("User", "unrelated-user")):
            with self.subTest(field=field):
                wrong = replace(exited, raw={**exited.raw, field: value})
                self.assertIsNone(linux_process_exit(started, EvidenceIndex([wrong, started])))

    def test_tls_flow_owner_corroborates_only_its_process_lineage(self):
        shell = replace(event("shell"), process_key="linux.example:shell")
        unrelated = replace(event("unrelated"), process_key="linux.example:unrelated")
        owner = replace(event("owner", 2), parent_process_key=shell.process_key)
        index = EvidenceIndex([shell, unrelated, owner])
        self.assertIsNone(linux_tls_anchor(owner, index, {"unrelated"}))
        self.assertIs(linux_tls_anchor(owner, index, {"shell", "unrelated"}), shell)
        self.assertIs(linux_tls_anchor(owner, index, {"owner", "shell"}), owner)

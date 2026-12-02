from dataclasses import replace
import unittest

from submission_agent.correlation import EvidenceIndex
from submission_agent.detection import analyze
from submission_agent.data_pipeline import _event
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


class LinuxAuthenticationTests(unittest.TestCase):
    def test_failed_ssh_then_success_links_only_matching_audit_session(self):
        def record(pid, second, program, message):
            text = f"<14>1 2026-01-01T00:00:{second:02}Z node {program} 10 - - {message}"
            return _event(pid, "data/node/syslog.log", 1, {"raw_text": text})

        failures = [record(str(i), i, "sshd", "Failed password for operator from 192.0.2.1 port 22")
                    for i in range(5)]
        success = record("login", 5, "sshd", "Accepted password for operator from 192.0.2.1 port 22")
        audit = record("audit", 5, "auditd",
                       "type=USER_START msg=audit(1.001:10): pid=10 ses=7 "
                       "msg='acct=\"operator\" addr=192.0.2.1 res=success'")
        syscall = record("syscall", 6, "auditd", 'type=SYSCALL msg=audit(1.002:11): ses=7 exe="/usr/bin/id" success=yes')
        execute = record("execute", 6, "auditd", 'type=EXECVE msg=audit(1.002:11): argc=1 a0="id"')
        # EXECVE records typically omit ses; the matching SYSCALL provides it.
        candidates = {c["physical_id"]: c for c in analyze([*failures, success, audit, syscall, execute], [])["candidates"]}
        self.assertEqual(candidates["0"]["evidence_ids"], ["0", "4", "login"])
        self.assertIn("login", candidates)
        self.assertEqual(candidates["execute"]["evidence_ids"], ["execute", "syscall", "audit"])
        other = record("other", 5, "sshd", "Accepted password for operator from 192.0.2.2 port 22")
        unrelated = {c["physical_id"] for c in analyze([*failures, other, audit, syscall, execute], [])["candidates"]}
        self.assertEqual(unrelated, {"0"})

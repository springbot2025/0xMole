from dataclasses import replace
import unittest

from submission_agent.correlation import EvidenceIndex
from submission_agent.detection import analyze
from submission_agent.data_pipeline import _event
from submission_agent.detection.linux_audit import _session_followups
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

    def test_session_followup_requires_root_and_same_process_file_open(self):
        login = event("login", kind="session")
        fields = {"AuditTime": "2.000", "AuditSerial": "2", "AuditUserId": "1000",
                  "AuditEffectiveUid": "0", "Terminal": "pts/2", "ProcessId": "20",
                  "Image": "/usr/bin/cat"}
        launch = replace(event("launch"), raw=fields)
        execute = replace(event("exec"), raw={"AuditType": "EXECVE", "Message": 'argc=2 a0="cat" a1="/etc/shadow"'})
        opened = replace(event("open"), raw={**fields, "AuditTime": "2.001", "AuditSerial": "3",
                         "Message": "SYSCALL=openat"})
        path = replace(event("path"), raw={"AuditType": "PATH", "Message": 'name="/etc/shadow"'})
        groups = {(login.hostname, ("2.000", "2")): [execute], (login.hostname, ("2.001", "3")): [path]}
        result = []

        def add(item, score, source, reason, **details):
            result.append((item.physical_id, score, details["tactics"]))

        _session_followups([(2.0, launch), (2.001, opened)], [], groups, login, 0, add)
        self.assertEqual(result, [("path", 0.83, ["TA0006"])])
        result.clear()
        unrelated = replace(opened, raw={**opened.raw, "ProcessId": "21"})
        _session_followups([(2.0, launch), (2.001, unrelated)], [], groups, login, 0, add)
        self.assertEqual(result, [("exec", 0.74, ["TA0006"])])
        result.clear()
        unprivileged = replace(launch, raw={**fields, "AuditEffectiveUid": "1000"})
        _session_followups([(2.0, unprivileged), (2.001, unrelated)], [], groups, login, 0, add)
        self.assertEqual(result, [])


    def test_persistence_requires_a_configuration_change(self):
        from submission_agent.detection.linux_audit import _session_persistence_changes

        login = event("login", kind="session")
        syscall = replace(event("syscall"), raw={"AuditTime": "2.000", "AuditSerial": "2",
                                                "Message": "a2=1 SYSCALL=openat"})
        path = replace(event("path"), raw={"AuditType": "PATH",
                                         "Message": 'name="/etc/systemd/system/example.service" nametype=NORMAL'})
        audit = {(login.hostname, ("2.000", "2")): [path]}
        findings = []

        def add(record, score, source, reason, **fields):
            findings.append((record.physical_id, fields["tactics"]))

        _session_persistence_changes([(2, syscall)], audit, login, add)
        self.assertEqual(findings, [])
        changed = replace(syscall, raw={**syscall.raw, "Message": "a2=201 SYSCALL=openat"})
        _session_persistence_changes([(2, changed)], audit, login, add)
        self.assertEqual(findings, [("path", ["TA0003"])])

    def test_runtime_audit_needs_matching_container_id_and_parent(self):
        from submission_agent.data_pipeline import _event

        def log(pid, second, source, message):
            stamp = f"2026-01-01T00:00:{second:02}Z"
            return _event(pid, "data/node/syslog.log", 1,
                          {"raw_text": f"<14>1 {stamp} node {source} - - - {message}"})

        identity = "a" * 64
        runtime = log("runtime", 2, "containerd", f'msg="connecting to shim {identity}"')
        syscall = log("shim", 1, "auditd", "type=SYSCALL msg=audit(1.000:1): pid=10 success=yes")
        launch = log("shim-exec", 1, "auditd",
                     f'type=EXECVE msg=audit(1.000:1): a0="containerd-shim-runc-v2" a1="-id" a2="{identity}"')
        shell = log("shell", 3, "auditd", 'type=SYSCALL msg=audit(3.000:2): ppid=10 pid=11 euid=0 tty=pts0 exe="/bin/bash" success=yes SYSCALL=execve')
        change = log("change", 4, "auditd", 'type=SYSCALL msg=audit(4.000:3): ppid=10 pid=11 exe="/bin/bash" success=yes SYSCALL=openat')
        path = log("path", 4, "auditd", 'type=PATH msg=audit(4.000:3): name="/mnt/host/etc/cron.d/example" nametype=CREATE')
        for app, expected in ((runtime, {"path", "shell"}),
                              (log("other-runtime", 2, "containerd", f'msg="connecting to shim {"b"*64}"'), set())):
            result = analyze([app, syscall, launch, shell, change, path], [])
            self.assertEqual({c["physical_id"] for c in result["candidates"]}, expected)
        unrelated_shell = replace(shell, raw={**shell.raw, "ParentProcessId": "99"})
        result = analyze([runtime, syscall, launch, unrelated_shell, change, path], [])
        self.assertEqual(result["candidates"], [])

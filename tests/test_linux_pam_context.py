"""Inert cross-source evidence for Linux PAM transition regression tests."""

import unittest
from datetime import datetime, timezone

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.linux_pam_context import pam_switch_fact, refine_pam_switches


HOST = "app.corp.example"
STAMP = int(datetime(2023, 4, 10, 11, 22, 4, tzinfo=timezone.utc).timestamp())


def audit(kind, second, serial, pid, uid, payload, *, login="4294967295"):
    return (f"data/{HOST}/audit/audit.log", f"type={kind} msg=audit({STAMP+second}.125:{serial}): "
            f"pid={pid} uid={uid} auid={login} ses=4294967295 msg='{payload} res=success'")


def pam(op, executable="su", target="ann"):
    return f'op=PAM:{op} acct="{target}" exe="/usr/bin/{executable}" hostname=? addr=? terminal=/dev/pts/2'


def auth(second, text):
    clock = datetime.fromtimestamp(STAMP + second, timezone.utc).strftime("%H:%M:%S")
    return f"data/{HOST}/auth.log", f"Apr 10 {clock} {HOST} {text}"


def logs():
    command = "id -a"
    return {
        "auth": audit("USER_AUTH", 0, 995, 5412, 41, pam("authentication")),
        "account": audit("USER_ACCT", 0, 996, 5412, 41, pam("accounting")),
        "grant": audit("CRED_ACQ", 1, 997, 5412, 41, pam("setcred")),
        "start": audit("USER_START", 1, 998, 5412, 41, pam("session_open")),
        "named-origin": auth(0, "su[5412]: Successful su for ann by nginx"),
        "terminal": auth(0, "su[5412]: + /dev/pts/2 nginx:ann"),
        "pam-uid": auth(0, "su[5412]: pam_unix(su:session): session opened for user ann by (uid=41)"),
        "sudo-auth": auth(21, "sudo: ann : TTY=pts/2 ; PWD=/srv/site ; USER=root ; COMMAND=/usr/bin/id -a"),
        "sudo-op": audit("USER_CMD", 21, 1010, 5480, 1047,
                         f'cwd="/srv/site" cmd={command.encode().hex()} terminal=pts/2'),
        "sudo-session": audit("USER_START", 21, 1011, 5480, 0, pam("session_open", "sudo", "root")),
    }


def marked(events):
    facts = []
    for ident, (path, line) in events.items():
        raw = {"_source_path": path, "raw_text": line}
        e = normalize(raw)
        if f := pam_switch_fact(e, raw):
            facts.append((Observation(ident, e.timestamp, e.source, e.host, "", ("", ""), (), (), []), f))
    refine_pam_switches(facts)
    return {r.ident for r, _ in facts if r.corroborated_signals}


class PamSwitchTest(unittest.TestCase):
    def test_non_default_service_uid_and_reordered_sources(self):
        full = logs()
        self.assertEqual(marked(dict(reversed(list(full.items())))), set(full))
        for entry in full:
            limited = {k: v for k, v in full.items() if k != entry}
            with self.subTest(missing=entry):
                self.assertEqual(marked(limited), set())

    def test_normal_operator_sudo_and_web_maintenance_do_not_qualify(self):
        events = logs()
        events = {k: (p, line.replace("nginx", "backupbot")) for k, (p, line) in events.items()}
        self.assertFalse(marked(events))
        events = logs()
        for k, (p, line) in list(events.items()):
            if k in {"auth", "account", "grant", "start"}:
                events[k] = p, line.replace("auid=4294967295", "auid=1000")
        self.assertFalse(marked(events))

    def test_wrong_scope_time_terminal_result_or_uid(self):
        for key, old, new in (
            ("named-origin", HOST, "app.other.example"), ("terminal", "pts/2", "pts/3"),
            ("pam-uid", "uid=41", "uid=33"), ("account", "res=success", "res=failed"),
            ("grant", "PAM:setcred", "PAM:accounting"), ("sudo-auth", "/srv/site", "/home/ann"),
            ("sudo-auth", "COMMAND=/usr/bin/id -a", "COMMAND=/usr/bin/id"),
            ("sudo-session", "pid=5480", "pid=5479"), ("auth", ":995)", ":999)"),
            ("sudo-auth", "11:22:25", "12:22:25"), ("named-origin", "for ann", "for Ann"),
        ):
            with self.subTest(key=key, old=old):
                events = logs()
                path, line = events[key]
                events[key] = path, line.replace(old, new)
                self.assertFalse(marked(events))

    def test_pid_reuse_duplicate_auth_and_calendar_year_fail_closed(self):
        for key in ("auth", "sudo-auth", "named-origin"):
            events = logs()
            events["duplicate"] = events[key]
            with self.subTest(duplicate=key):
                self.assertFalse(marked(events))
        events = logs()
        old = int(datetime(2022, 4, 10, 11, 22, 4, tzinfo=timezone.utc).timestamp())
        p, text = events["auth"]
        events["different-year"] = p, text.replace(str(STAMP), str(old)).replace("pid=5412", "pid=99999")
        self.assertFalse(marked(events))

    def test_terminal_reassigned_or_su_closed_before_sudo(self):
        for event in (
            audit("USER_END", 4, 999, 5412, 41, pam("session_close")),
            audit("USER_START", 4, 999, 5511, 0,
                  'op=PAM:session_open acct="ann" exe="/usr/sbin/sshd" terminal=/dev/pts/2', login="1000"),
        ):
            events = logs()
            events["boundary"] = event
            self.assertFalse(marked(events))

    def test_direct_root_login_requires_full_successful_switch(self):
        events = {k: (p, t.replace("ann", "root")) for k, (p, t) in logs().items() if not k.startswith("sudo")}
        self.assertEqual(marked(events), set(events))
        events.pop("terminal")
        self.assertFalse(marked(events))


if __name__ == "__main__":
    unittest.main()

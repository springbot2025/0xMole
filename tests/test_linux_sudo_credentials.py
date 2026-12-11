import unittest

from test_linux_pam_context import HOST, audit, pam
from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.linux_pam_context import pam_switch_fact, refine_pam_switches
from oxmole.linux_sudo_credentials import refine_sudo_credentials


def sources(command="cat /etc/shadow", login="4294967295"):
    request = audit("USER_CMD", 1, 22, 870, 1060,
                    f'cwd="/srv/example" cmd={command.encode().hex()} terminal=pts/2', login=login)
    root = audit("USER_START", 1, 23, 870, 0, pam("session_open", "sudo", "root"), login=login)
    return {"request": {"_source_path": request[0], "raw_text": request[1]},
            "root": {"_source_path": root[0], "raw_text": root[1]}}


def evaluate(inputs, review=True):
    entries = []
    for ident, record in inputs.items():
        event = normalize(record)
        fact = pam_switch_fact(event, record, review)
        if fact:
            row = Observation(ident, event.timestamp, event.source, event.host, "audit", ("", ""), (), (), [])
            entries.append((row, fact))
    refine_pam_switches(entries)
    if review:
        refine_sudo_credentials(entries)
    return {row.ident: row for row, fact in entries}


class SudoCredentialReview(unittest.TestCase):
    def test_pairs_request_with_separate_authorization_without_static_claim(self):
        for login in ("4294967295", "1013"):
            rows = evaluate(dict(reversed(list(sources(login=login).items()))))
            self.assertEqual(rows["request"].witnesses, ("root",))
            self.assertEqual(rows["request"].review_signals[0][0], "TA0006")
            self.assertNotEqual(rows["request"].audit_event, rows["root"].audit_event)
            self.assertNotIn("successfully read", rows["request"].review_note.lower())
            self.assertFalse(any(r.corroborated_signals for r in rows.values()))
            self.assertFalse(any(r.review_group for r in evaluate(sources(login=login), False).values()))
        self.assertTrue(evaluate(sources("/bin/head -n 1 /etc/gshadow"))["request"].review_group)

    def test_unrelated_commands_and_compound_shell_expressions_stay_quiet(self):
        for cmd in ("cat /etc/passwd", "tail /var/log/syslog", "cat /etc/shadow.bak", "ls -laR /root/",
                    "sh -c 'cat /etc/shadow'", "cat /etc/shadow && true", "cat /etc/shadow; date",
                    "cat /etc/shadow >/tmp/note", "echo cat /etc/shadow", "cp /tmp/ordinary /etc/shadow",
                    "/tmp/cat /etc/shadow", "cat -n /etc/passwd", "cat /etc/../etc/shadow",
                    "tail -n 0 /root/.ssh/id_ed25519", "cat /home/guest/.ssh/id_rsa.pub"):
            with self.subTest(cmd=cmd):
                self.assertFalse(any(r.review_signals for r in evaluate(sources(cmd)).values()))

    def test_collector_node_boot_tty_pid_session_and_bounded_order(self):
        records = sources()
        for name, old, new in (("root", "pid=870", "pid=871"), ("root", "pts/2", "pts/3"),
                               ("root", "ses=4294967295", "ses=5"), ("root", "auid=4294967295", "auid=1013"),
                               ("root", "uid=0 ", "uid=200 "), ("root", 'acct="root"', 'acct="other"'),
                               ("root", "/usr/bin/sudo", "/usr/bin/su"), ("root", "type=", "node=other type="),
                               ("root", ":23)", ":22)"), ("root", "session_open", "session_close"),
                               ("request", "res=success", "res=failed"), ("root", "res=success", "res=failed")):
            with self.subTest(name=name, old=old, new=new):
                r = records[name]
                changed = records | {name: r | {"raw_text": r["raw_text"].replace(old, new)}}
                self.assertFalse(any(row.review_signals for row in evaluate(changed).values()))
        root = records["root"]
        later = audit("USER_START", 4, 23, 870, 0, pam("session_open", "sudo", "root"))
        for change in ({"_source_path": root["_source_path"].replace(HOST, "other.example")},
                       {"boot_id": "f" * 32}, {"raw_text": later[1]}, {"boot_id": "invalid"}):
            self.assertFalse(any(r.review_signals for r in evaluate(records | {"root": root | change}).values()))
        for k in ("request", "root"):
            self.assertFalse(any(r.review_signals for r in evaluate({k: records[k]}).values()))
            self.assertFalse(any(r.review_signals for r in evaluate(records | {"duplicate": records[k]}).values()))


if __name__ == "__main__":
    unittest.main()

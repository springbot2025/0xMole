import unittest

from oxmole.detection import collect, predict


def entry(text, second):
    return {"_source_path": "data/host/auth.log", "raw_text": f"Feb  8 12:00:{second:02} host {text}"}


def observations():
    data = {
        "new": entry("useradd[512]: new user: name=taylor, UID=1671, GID=1671, home=/home/taylor, shell=/bin/bash", 1),
        "ssh": entry("sshd[43]: Accepted publickey for taylor from 192.0.2.9 port 22334 ssh2: ED25519 SHA256:"+"a"*43, 9),
        "session": entry("sshd[43]: pam_unix(sshd:session): session opened for user taylor(uid=1671) by (uid=0)", 9),
    }
    for key, command, sec in (("protected", "/bin/head /etc/gshadow", 13), ("inventory", "/usr/bin/lsusb", 19),
                              ("virtualization", "/usr/bin/systemd-detect-virt", 22)):
        data[key] = entry(f"sudo: taylor : PWD=/home/taylor ; USER=root ; COMMAND={command}", sec)
        data[key+"-root"] = entry("sudo: pam_unix(sudo:session): session opened for user root(uid=0) by (uid=1671)", sec)
    return data


def score(records, review=False):
    rows = collect(records.items(), review)
    return predict([r for r in rows if not r.review_only] if review else rows)


class ConfirmedFirstLogin(unittest.TestCase):
    def test_distinct_actions_same_new_uid_both_modes(self):
        for mode in (False, True):
            out = score(observations(), mode)
            self.assertEqual(set(out["physical_id_set"]), {"new", "session", "ssh", "protected", "inventory", "virtualization"})
            self.assertEqual(set(out["ta_physical_ids"]["TA0007"]), {"inventory", "virtualization"})
            self.assertEqual(out["ta_physical_ids"]["TA0006"], ["protected"])

    def test_missing_uid_or_either_inventory_dimension_is_insufficient(self):
        for key in ("new", "ssh", "session", "protected", "protected-root", "inventory", "virtualization-root"):
            data = observations()
            del data[key]
            self.assertFalse(score(data)["physical_id_set"], key)

    def test_concurrent_requests_replaced_account_and_closed_login(self):
        for case in ("concurrent", "uid", "clock", "login", "recreate", "close", "other-host", "wrong-pid"):
            with self.subTest(case=case):
                data = observations()
                if case == "concurrent":
                    clone = {**data["protected"], "raw_text": data["protected"]["raw_text"].replace("taylor :", "operator :")}
                    data = dict((item for k, v in data.items() for item in
                                 ([(k, v),("other", clone)] if k == "protected" else [(k, v)])))
                elif case in {"login", "recreate", "close"}:
                    extra = {"login": data["ssh"]["raw_text"].split(" host ", 1)[1].replace("[43]", "[98]"),
                             "recreate": "userdel[77]: delete user 'taylor'",
                             "close": "sshd[43]: pam_unix(sshd:session): session closed for user taylor"}[case]
                    data = dict(item for k, v in data.items() for item in
                                ([("boundary", entry(extra, 12)),(k, v)] if k == "protected" else [(k, v)]))
                else:
                    key, before, after = {
                        "uid": ("protected-root","uid=1671","uid=1670"),
                        "clock": ("virtualization","12:00:22", "10:00:22"),
                        "other-host": ("inventory-root"," host sudo:", " other sudo:"),
                        "wrong-pid": ("inventory-root","sudo:", "sudo[9]:")}[case]
                    data[key]["raw_text"] = data[key]["raw_text"].replace(before, after)
                self.assertFalse(score(data)["physical_id_set"])

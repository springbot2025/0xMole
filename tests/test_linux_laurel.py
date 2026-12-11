"""Physical-line and account-lifetime regressions for LAUREL audit exports."""
import copy
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from oxmole.detection import collect, predict
from oxmole.runner import load_indexed_records
from test_linux_account_links import inspect, scenario, syslog


def export():
    # Shape emitted by upstream v0.8.2. The syscall and argv are one input line.
    return {
        "request": {"ID": "1700000000.020:40", "NODE": "endpoint", "SYSCALL": {
            "arch": "0xc000003e", "syscall": 59, "success": "yes", "exit": 0,
            "ppid": 24, "pid": 44, "auid": 1005, "uid": 0, "euid": 0, "tty": "pts7",
            "ses": 6, "exe": "/usr/sbin/useradd", "ARGV": []},
            "EXECVE": {"argc": 5, "ARGV": ["useradd", "-o", "-u", "0", "acct_one"]}},
        "effect": {"ID": "1700000001.020:41", "NODE": "endpoint", "ADD_USER": {
            "pid": 44, "uid": 0, "auid": 1005, "ses": 6, "msg": {"op": "adding user",
            "id": "0", "acct": "acct_one", "exe": "/usr/sbin/useradd", "terminal": "pts/7", "res": "success"}}},
        "delete": {"ID": "1700000007.020:47", "NODE": "endpoint", "DEL_USER": {
            "pid": 55, "uid": 0, "auid": 1005, "ses": 6, "msg": {"op": "deleting user",
            "id": "0", "acct": "acct_one", "exe": "/usr/sbin/userdel", "terminal": "pts/7", "res": "success"}}},
    }


def observe(records):
    indexed = [(key, {"_source_path": "data/endpoint/laurel.jsonl", **raw}) for key, raw in records.items()]
    rows = collect(indexed, True)
    ids = predict([r for r in rows if not r.review_only])["physical_id_set"]
    return ids, {(r.ident, peer, label) for r in rows for peer, label in r.account_links}


class LaurelTests(unittest.TestCase):
    def test_impossible_missing_and_conflicting_process_identity_in_both_formats(self):
        for change in ("zero", "self-parent", "out-of-range", "missing-ppid", "missing-result-pid",
                       "same-event-different-pid", "same-result-different-pid", "unknown-result-copy"):
            structured = export()
            native = scenario()
            if change in {"zero", "self-parent", "out-of-range"}:
                pid = {"zero": 0, "self-parent": 24, "out-of-range": 1 << 22}[change]
                structured["request"]["SYSCALL"]["pid"] = structured["effect"]["ADD_USER"]["pid"] = pid
                for k in ("launch", "created"):
                    native[k]["raw_text"] = native[k]["raw_text"].replace(" pid=44 ", f" pid={pid} ")
            elif change == "missing-ppid":
                del structured["request"]["SYSCALL"]["ppid"]
                native["launch"]["raw_text"] = native["launch"]["raw_text"].replace("ppid=24 ", "")
            elif change == "missing-result-pid":
                del structured["effect"]["ADD_USER"]["pid"]
                native["created"]["raw_text"] = native["created"]["raw_text"].replace("pid=44 ", "")
            else:
                key, nkey, component = (("request", "launch", "SYSCALL") if change == "same-event-different-pid"
                                        else ("effect", "created", "ADD_USER"))
                structured["duplicate"] = copy.deepcopy(structured[key])
                native["duplicate"] = dict(native[nkey])
                if change == "unknown-result-copy":
                    structured["duplicate"][component]["msg"]["res"] = "unknown"
                    old, new = "res=success", "res=unknown"
                else:
                    structured["duplicate"][component]["pid"] = 66
                    old, new = " pid=44 ", " pid=66 "
                native["duplicate"]["raw_text"] = native["duplicate"]["raw_text"].replace(old, new)
            with self.subTest(change=change):
                for records in (structured, dict(reversed(structured.items()))):
                    self.assertEqual(observe(records)[0], [])
                for records in (native, dict(reversed(native.items()))):
                    self.assertEqual(inspect(records)[0], [])

    def test_indexed_official_formats_keep_one_id_per_actual_line(self):
        for relative in ("data/endpoint/laurel/audit.log", "data/endpoint/laurel.jsonl"):
            with self.subTest(relative=relative), TemporaryDirectory() as work:
                root = Path(work)
                log = root / relative
                log.parent.mkdir(parents=True)
                source = export()
                # LAUREL can flush the earlier request after ADD_USER when no EOE was captured.
                order = ["effect", "request", "delete"]
                log.write_text("".join(json.dumps(source[key]) + "\n" for key in order), encoding="utf-8")
                index = root / "Label_Index.json"
                index.write_text(json.dumps({key: {"filepath": relative, "linenumber": n}
                                             for n, key in enumerate(order, 1)}), encoding="utf-8")
                rows = collect(load_indexed_records(index, root / "data"), True)
                self.assertTrue({r.ident for r in rows} <= set(order))
                self.assertEqual(predict([r for r in rows if not r.review_only])["physical_id_set"], ["effect"])
                request = next(r for r in rows if r.ident == "request")
                self.assertEqual(request.account_links, (("effect", "reported-account-creation"),))
                effect = next(r for r in rows if r.ident == "effect")
                self.assertEqual(effect.witnesses, ("request",))

    def test_deletion_changes_subsequent_links(self):
        records = export()
        records["ssh"] = syslog(15, "sshd[91]", "Accepted password for acct_one from 192.0.2.7 port 51000 ssh2")
        records["pam"] = syslog(16, "sshd[91]", "pam_unix(sshd:session): session opened for user acct_one(uid=0) by (uid=0)")
        ids, links = observe(records)
        self.assertEqual(ids, ["effect"])
        self.assertEqual(links, {("request", "effect", "reported-account-creation")})
        for changed in ("failure", "other-name", "other-host"):
            rows = copy.deepcopy(records)
            if changed == "failure":
                rows["delete"]["DEL_USER"]["msg"]["res"] = "failed"
            elif changed == "other-name":
                rows["delete"]["DEL_USER"]["msg"]["acct"] = "acct_two"
            else:
                rows["delete"]["NODE"] = "other"
            with self.subTest(change=changed):
                ids, links = observe(rows)
                self.assertEqual(ids, ["effect"])
                self.assertIn(("effect", "pam", "later-account-session"), links)

    def test_uncertain_sources_and_ordinary_requests_do_not_select(self):
        for change in ("ordinary", "absent-result", "failed", "unknown", "no-name", "no-uid", "copy",
                       "node", "collector", "boot", "stream", "file", "auid", "pid", "argc", "title", "string-only",
                       "different-target", "other-tool", "translated-only", "bad-event-id", "sequence"):
            records = export()
            request, effect = records["request"], records["effect"]
            change_msg = effect["ADD_USER"]["msg"]
            if change == "ordinary":
                request["EXECVE"] = {"argc": 3, "ARGV": ["useradd", "-m", "acct_one"]}
                change_msg["id"] = "1001"
            elif change == "absent-result":
                del records["effect"]
            elif change in ("failed", "unknown"):
                change_msg["res"] = change
            elif change in ("no-name", "no-uid"):
                del change_msg["acct" if change == "no-name" else "id"]
            elif change == "copy":
                records["replay"] = copy.deepcopy(effect)
            elif change == "node":
                effect["NODE"] = "other"
            elif change in ("collector", "stream", "file"):
                effect["_source_path"] = {"collector": "data/other/laurel.jsonl", "stream": "data/endpoint/other/laurel.jsonl",
                                          "file": "data/endpoint/users-export.jsonl"}[change]
            elif change == "boot":
                effect["boot_id"] = "1" * 32
            elif change in ("auid", "pid"):
                effect["ADD_USER"][change] = 1235
            elif change == "argc":
                request["EXECVE"]["argc"] += 1
            elif change == "title":
                request["PROCTITLE"] = {"ARGV": ["useradd", "acct_two"]}
            elif change == "string-only":
                request["EXECVE"] = {"argc": 5, "ARGV_STR": "useradd -o -u 0 acct_one"}
            elif change == "different-target":
                change_msg["acct"] = "acct_two"
            elif change == "other-tool":
                change_msg["exe"] = "/usr/sbin/usermod"
            elif change == "translated-only":
                del request["SYSCALL"]["syscall"]
                request["SYSCALL"]["SYSCALL"] = "execve"
            elif change == "bad-event-id":
                effect["ID"] = []
            elif change == "sequence":
                effect["ID"] = "1700000001.020:39"
            with self.subTest(change=change):
                self.assertEqual(observe(records)[0], [])

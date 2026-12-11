"""Exercise Linux event attribution with inert synthetic endpoint and auth logs."""

import copy
import unittest
from datetime import datetime, timezone

from oxmole.detection import Observation
from oxmole.event import normalize
from oxmole.linux_operation_context import linux_operation_fact, refine_linux_operations


START = 1_700_000_000
KEY = "Ab" * 21 + "c"


def endpoint(seconds, session, image, pid, kind="file", action="open", **props):
    return {"_source_path": "data/host/ecar.json", "hostname": "alpha.corp.example",
            "timestamp_ms": round((START + seconds) * 1000), "principal": "operator", "pid": pid,
            "ppid": props.pop("ppid", 7), "object": kind, "action": action,
            "properties": {"session_id": str(session), "image_path": image, "outcome": "success",
                           "file_access_mode": "read-only", **props}}


def syslog(seconds, message, host="192.0.2.8"):
    stamp = datetime.fromtimestamp(START + seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    return {"_source_path": f"data/{host}/syslog.log", "raw_text": f"{stamp} {host} {message}"}


def scenario():
    e = {
        "dual-source": endpoint(.4, 12, "/usr/sbin/sshd", 500, "user_session", "start", src_ip="192.0.2.155"),
        "directory-db": endpoint(1.3, 12, "/usr/bin/python3", 530, file_path="/var/lib/samba/private/sam.ldb"),
        "observed-fork": endpoint(.8, 12, "/usr/bin/python3", 530, "audit", "fork", syscall="clone", audit_exit="531"),
        "query": endpoint(1, 12, "/usr/bin/python3", 531, "audit", "close",
                          ppid=530, command_line="/usr/bin/python3 /usr/bin/samba-tool group list"),
        "repeated-title": endpoint(1.1, 12, "/usr/bin/python3", 531, "audit", "close",
                                  ppid=530, command_line="/usr/bin/python3 /usr/bin/samba-tool group list"),
        "credential": endpoint(241, 14, "/usr/bin/pdbedit", 780, command_line="pdbedit -Lvw",
                               file_path="/var/lib/samba/private/passdb.tdb"),
        "ordinary-lib": endpoint(241.1, 14, "/usr/bin/pdbedit", 780, command_line="pdbedit -Lvw",
                                 file_path="/lib/libc.so"),
        "document": endpoint(481, 19, "/usr/bin/scp", 900, file_path="/home/operator/forecast.ods"),
    }
    for seconds, session in ((0, 12), (240, 14), (480, 19)):
        e[f"session-{session}"] = syslog(seconds + .1, f"New session {session} of user operator.")
        e[f"accepted-{session}"] = syslog(seconds, f"Accepted publickey for operator from 192.0.2.155 "
                                                  f"port 50653 ssh2: ED25519 SHA256:{KEY}")
    return e


def results(records):
    facts = []
    for ident, raw in records.items():
        e = normalize(raw)
        if fact := linux_operation_fact(e, raw):
            facts.append((Observation(ident, e.timestamp, e.source, e.host, e.object_type,
                                      (e.image, e.target), (), (), []), fact))
    refine_linux_operations(facts)
    return {r.ident: r.corroborated_signals[0][0] for r, _ in facts if r.corroborated_signals}


class LinuxOperationsTest(unittest.TestCase):
    def test_distinct_actions_and_one_representative_for_repeated_command(self):
        expected = {"credential": "TA0006", "query": "TA0007", "observed-fork": "TA0007",
                    "directory-db": "TA0007", "document": "TA0009"}
        logs = scenario()
        self.assertEqual(expected, results(logs))
        self.assertEqual(expected, results(dict(reversed(list(logs.items())))))

    def test_regular_remote_account_listing_and_transfer(self):
        logs = scenario()
        for command in ("pdbedit -L", "pdbedit -l -w", "pdbedit --list --help --pwd-nt-hash",
                        "echo pdbedit -Lvw", "pdbedit --list --user=--pwd-nt-hash"):
            with self.subTest(command=command):
                logs["credential"]["properties"]["command_line"] = command
                self.assertEqual({}, results(logs))

    def test_session_alias_requires_both_native_identity_and_unique_remote(self):
        for mutation in ("different-peer", "no-bridge", "ambiguous-login", "ambiguous-alias", "late-session"):
            with self.subTest(mutation=mutation):
                logs = scenario()
                if mutation == "different-peer":
                    logs["dual-source"]["properties"]["src_ip"] = "198.51.100.101"
                elif mutation == "no-bridge":
                    del logs["dual-source"]
                elif mutation == "ambiguous-login":
                    logs["other-accepted"] = copy.deepcopy(logs["accepted-12"])
                elif mutation == "ambiguous-alias":
                    logs["other-session"] = syslog(.1, "New session 12 of user operator.", "192.0.2.9")
                    msg = logs["accepted-12"]["raw_text"].split(" ", 2)[-1]
                    logs["other-accepted"] = syslog(0, msg, "192.0.2.9")
                else:
                    logs["session-12"] = syslog(31, "New session 12 of user operator.")
                self.assertEqual({"credential": "TA0006"}, results(logs))

    def test_case_sensitive_key_and_distinct_sessions(self):
        logs = scenario()
        logs["accepted-14"]["raw_text"] = logs["accepted-14"]["raw_text"].replace(KEY, KEY.swapcase())
        self.assertEqual({"credential": "TA0006"}, results(logs))
        logs = scenario()
        logs["document"]["properties"]["session_id"] = "14"
        self.assertNotIn("document", results(logs))

    def test_unrelated_fork_unknown_title_or_wrong_read_do_not_confirm(self):
        for label, field, value in (("observed-fork", "audit_exit", "983"), ("directory-db", "outcome", "failure"),
                                    ("directory-db", "file_path", "/var/lib/samba/private/SAM.LDB"),
                                    ("directory-db", "file_access_mode", "write-only")):
            with self.subTest(field=field):
                logs = scenario()
                logs[label]["properties"][field] = value
                self.assertEqual({"credential": "TA0006", "document": "TA0009"}, results(logs))

    def test_document_read_is_collection_and_requires_supported_operation(self):
        for field, value in (("file_access_mode", "write-only"), ("image_path", "/usr/bin/SCP"),
                             ("file_path", "/tmp/notes.csv"), ("file_path", "/root/../tmp/notes.csv")):
            with self.subTest(field=field):
                logs = scenario()
                logs["document"]["properties"][field] = value
                self.assertNotIn("document", results(logs))

    def test_staged_credential_file_requires_matching_real_read(self):
        source = endpoint(3, 0, "/bin/cp", 701, "file", "read", file_path="/etc/shadow",
                          command_line="/bin/cp /etc/shadow /dev/shm/shadow-copy")
        self.assertEqual({"read": "TA0006"}, results({"read": source}))
        for field, value in (("command_line", "echo cp /etc/shadow /dev/shm/shadow-copy"),
                             ("file_path", "/etc/passwd"), ("command_line", "/bin/cp /etc/shadow /var/backups/h")):
            altered = copy.deepcopy(source)
            altered["properties"][field] = value
            self.assertEqual({}, results({"read": altered}))


if __name__ == "__main__":
    unittest.main()

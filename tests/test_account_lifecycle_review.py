import json
import re
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from time import monotonic

from oxmole.detection import Observation, collect, predict
from oxmole.investigator import EvidenceReview, investigate
from test_linux_account_links import scenario
from test_native_linux_audit import line, proctitle


def account_rows(root_role):
    host = "alpha.corp"
    group = ("linux-account-use", host, "create")
    root = Observation("create", 100.0, "text", "alpha", "audit", ("ADD_USER", "operator"),
                       (), (), [], host_identity=host, review_only=True, review_group=group,
                       review_role=root_role, review_signals=[("", 70, "successful-account-creation")],
                       audit_event=("audit", host, "audit.log", "boot", "100", "0", "8"),
                       witnesses=("launch", "login"))
    launch = replace(root, ident="launch", review_role="account-use-witness", review_signals=[],
                     activity=("useradd", "operator"), witnesses=(), timestamp=98.0,
                     audit_event=("audit", host, "audit.log", "boot", "98", "0", "7"))
    login = replace(launch, ident="login", activity=("Accepted", "operator"), timestamp=140.0,
                    source="syslog", kind="auth", audit_event=())
    return [root, launch, login]


class AccountLifecycleReview(unittest.TestCase):
    @staticmethod
    def sparse():
        def audit(kind, body, offset):
            return line(kind, body, stamp=str(1700000000 + offset) + ".001", serial=offset+100)

        def login(kind, op, offset):
            return audit(kind, f'pid=52 uid=0 auid=1007 ses=8 msg=\'op={op} acct="operator" '
                         'exe="/usr/sbin/sshd" addr=192.0.2.4 terminal=ssh res=success\'', offset)

        return {"request": proctitle(["useradd", "operator"], stamp="1700000001.001", serial=101),
                "create": audit("ADD_USER", 'pid=44 uid=0 auid=1001 ses=2 msg=\'op=add-user acct="operator" '
                                'exe="/usr/sbin/useradd" terminal=pts/4 res=success\'', 3),
                "login": login("USER_AUTH", "PAM:authentication", 9),
                "session": login("USER_START", "PAM:session_open", 10)}

    def test_title_without_syscall_can_show_actual_ssh_observations(self):
        for local in (False, True):
            logs = self.sparse()
            if local:
                for doc in logs.values():
                    doc["raw_text"] = re.sub(r"17000000(\d\d)\.001", r"04/05/24 08:00:\1.001", doc["raw_text"])
                logs["request"]["raw_text"] = logs["request"]["raw_text"].split("proctitle=")[0] + "proctitle=useradd operator"
            rows = collect(reversed(list(logs.items())), True)
            self.assertEqual(set(logs), {row.ident for row in rows})
            review = EvidenceReview(rows, {"physical_id_set": []})
            packet = json.loads(review.frame(review.start([next(i for i, r in enumerate(rows) if r.ident == "request")]),
                                             "screen")[0])["events"]
            self.assertEqual(len(packet), 4)
            self.assertTrue(all(not p["links"] for p in packet))
            self.assertFalse(predict(collect(logs.items()))["physical_id_set"])

    def test_sparse_association_rejects_wrong_host_name_failed_login_and_identity_reuse(self):
        for reason in ("host", "name", "failed", "after-delete", "duplicate"):
            with self.subTest(reason=reason):
                logs = self.sparse()
                del logs["session"]
                if reason == "host":
                    logs["login"]["raw_text"] = "node=alpha.other " + logs["login"]["raw_text"]
                if reason == "name":
                    logs["login"]["raw_text"] = logs["login"]["raw_text"].replace('acct="operator"', 'acct="other"')
                if reason == "failed":
                    logs["login"]["raw_text"] = logs["login"]["raw_text"].replace("res=success", "res=failed")
                if reason == "after-delete":
                    logs["delete"] = line("DEL_USER", "pid=45 uid=0", stamp="1700000006.001", serial=106)
                if reason == "duplicate":
                    logs["copy"] = dict(logs["login"])
                self.assertNotIn("login", [r.ident for r in collect(logs.items(), True)])

    def test_verified_operation_context_does_not_imply_attack_attribution(self):
        for role in ("account-created", "account-created-and-used"):
            with self.subTest(role=role):
                rows = account_rows(role)
                baseline = {"physical_id_set": [], "ta_physical_ids": {}}
                review = EvidenceReview(rows, baseline)
                events = json.loads(review.frame(review.start([0]), "screen")[0])["events"]
                self.assertEqual(set(events[0]["action_context"]), {"e2", "e3"})
                self.assertTrue(all(not event["links"] for event in events))
                packets = []

                class Accuser:
                    def review(self, prompt, payload, **kwargs):
                        docs = json.loads(payload)["events"]
                        packets.append(docs)
                        return {"findings": [{"id": d["id"], "tactic": "TA0003", "confidence": "high",
                                              "support": [peer["id"] for peer in docs if peer != d]}
                                             for d in docs]}

                with ThreadPoolExecutor(2) as executor:
                    result, _ = investigate(rows, baseline, Accuser(), monotonic()+20, executor, False, None)
                self.assertTrue(packets)
                self.assertEqual(result, baseline)

    def test_cross_stream_lookup_requires_exact_host_group_and_witness_role(self):
        rows = account_rows("account-created-and-used")
        login = rows[-1]
        other = [replace(login, ident="same-short-host", host_identity="alpha.lab"),
                 replace(login, ident="another-creation", review_group=("linux-account-use", "alpha.corp", "old")),
                 replace(login, ident="unverified-role", review_role="")]
        rows[0].witnesses += tuple(r.ident for r in other)
        review = EvidenceReview(rows + other, {"physical_id_set": []})
        self.assertEqual(review.tools.witnesses(0), [1, 2])
        self.assertEqual(review.tools.query({"tool": "trace", "anchor": "e1"}, {"e1": 0},
                                            deadline=monotonic()+2), [1, 2])

    def test_previous_account_evidence_can_keep_its_own_group(self):
        root, launch, login = account_rows("account-created-and-used")
        root.review_activity = ("PAM session", "operator")
        launch = replace(launch, review_group=("linux-account-audit", "alpha.corp", "r2"),
                         review_role="account-audit-witness", review_activity=("EXECVE", "operator"))
        unrelated = replace(launch, ident="another-user", review_activity=("EXECVE", "other"))
        root.witnesses += (unrelated.ident,)
        review = EvidenceReview([root, launch, login, unrelated], {"physical_id_set": []})
        self.assertEqual(review.tools.witnesses(0), [1, 2])
        packet = json.loads(review.frame(review.start([0]), "screen")[0])["events"]
        self.assertEqual(set(packet[0]["action_context"]), {"e2", "e3"})
        self.assertEqual(packet[0]["links"], [])

    def test_request_exposes_its_own_typed_relations_without_tactic_citations(self):
        created, request, login = account_rows("account-created-and-used")
        request.account_links = ((created.ident, "reported creation"), (login.ident, "subsequent authentication"),
                                 ("foreign", "subsequent authentication"))
        foreign = replace(login, ident="foreign", host_identity="alpha.other")
        review = EvidenceReview([request, created, login, foreign], {"physical_id_set": []})
        packet = json.loads(review.frame(review.start([0]), "screen")[0])["events"]
        self.assertEqual(packet[0]["account_context"], {"e2": "reported creation", "e3": "subsequent authentication"})
        self.assertEqual(packet[0]["action_context"], ["e2", "e3"])
        self.assertEqual(packet[0]["links"], [])
        self.assertEqual(review.tools.query({"tool": "trace", "anchor": "e1"}, {"e1": 0},
                                            deadline=monotonic()+2), [1, 2])

    def test_request_remains_visible_with_its_creation_report_across_review_groups(self):
        root, launch, login = account_rows("account-created-and-used")
        earlier = ("linux-account-use", root.host_identity, "native-add")
        requests = [replace(launch, ident=kind, review_group=earlier, operation=kind,
                            review_activity=(kind, "operator"),
                            account_links=((root.ident, "pid-account-reported-account-creation"),))
                    for kind in ("SYSCALL", "PROCTITLE", "EXECVE")]
        root.witnesses = (login.ident, *(row.ident for row in requests))
        rows = [root, login, *requests]
        review = EvidenceReview(rows, {"physical_id_set": []})
        packet = json.loads(review.frame(review.start([0]), "screen")[0])["events"]
        argv = next((e for e in packet if e["operation"] == "EXECVE"), None)
        self.assertIsNotNone(argv)
        self.assertEqual(argv["account_context"], {"e1": "pid-account-reported-account-creation"})
        self.assertFalse(any(e["links"] for e in packet))

    def test_account_origin_citations_require_an_independent_same_host_source_and_persistence(self):
        root, origin, login = account_rows("account-created-and-used")
        root.account_origin_ids = (root.ident, origin.ident, login.ident)
        login.host_identity = "alpha.other-corp"
        baseline = {"physical_id_set": [], "ta_physical_ids": {}}
        for score, tactic, expected in ((0, "TA0003", []), (91, "TA0006", []), (91, "TA0003", ["e2"])):
            with self.subTest(tactic=tactic, score=score):
                root.corroborated_signals = [(tactic, score, "verified-source")]
                review = EvidenceReview([root, origin, login], baseline)
                self.assertEqual(review.tools.account_origins(0), [1])
                packet = json.loads(review.frame(review.start([0]), "screen")[0])["events"]
                self.assertEqual(packet[0]["links"], expected)

    def test_full_collector_delivers_direct_request_to_report_and_login_in_model_packet(self):
        rows = collect(scenario("ordinary").items(), review_context=True)
        packet_facts = {}

        class ReadOnlyReviewer:
            def review(self, prompt, payload, **kwargs):
                for event in json.loads(payload)["events"]:
                    origin = rows[int(event["id"][1:])-1].ident
                    for alias, relation in event.get("account_context", {}).items():
                        packet_facts[origin, rows[int(alias[1:])-1].ident] = relation
                return {}

        baseline = predict([r for r in rows if not r.review_only])
        with ThreadPoolExecutor(1) as executor:
            result, _ = investigate(rows, baseline, ReadOnlyReviewer(), monotonic()+15, executor, False, None)
        self.assertFalse(result["physical_id_set"])
        self.assertEqual(packet_facts["argv", "db"], "reported-account-creation")
        self.assertEqual(packet_facts["argv", "auth"], "later-account-authentication")
        self.assertEqual(packet_facts["auth", "open"], "same-sshd-session")

"""Offline regression coverage from HTTP records through model evidence and ranking."""

from concurrent.futures import ThreadPoolExecutor
import json
from time import monotonic
import unittest
from unittest.mock import Mock
from urllib.parse import urlencode

from oxmole.detection import Observation, collect, predict
from oxmole.investigator import EvidenceReview, _merge, investigate


TOKEN = "sample-private-8361"
BASE_TS = 1710000000


def request(ident, seconds, vector, *, query_key="data", resource="/uploads/snapshot.php", **changes):
    query = urlencode({query_key: json.dumps(vector)})
    record = {
        "_source_path": "data/sensor/http.json", "ts": BASE_TS + seconds,
        "id.orig_h": "192.0.2.18", "id.resp_h": "192.0.2.44", "id.resp_p": 80,
        "host": "service.example", "user_agent": "fixture-client", "method": "GET",
        "status_code": 200, "response_body_len": 16, "uri": resource + "?" + query,
    }
    return ident, {**record, **changes}


def discovery(seconds=4, second_vector=None):
    return [
        request("source-record-46", 0, ["uname", "-r"]),
        request("source-record-53", seconds, second_vector or ["id"]),
    ]


FETCH = ["curl", "https://fixture.example/archive?key=" + TOKEN]


class WebReviewRoutingTests(unittest.TestCase):
    def test_model_receives_action_summaries_and_links_to_original_records(self):
        actions = [
            ("fetch", FETCH, "remote-fetch", "TA0011"),
            ("read", ["cat", "/srv/" + TOKEN + "/.env"], "read-config", "TA0006"),
            ("query", ["psql", "select password_hash from " + TOKEN], "read-login-material", "TA0006"),
            ("unpack", ["tar", "-xf", TOKEN + ".tar"], "archive-unpack", "TA0002"),
        ]
        inputs = discovery() + [request(ident, 6, args) for ident, args, _, _ in actions]
        rows = collect(inputs, review_context=True)
        baseline = predict(rows)
        self.assertEqual(set(baseline["physical_id_set"]), {ident for ident, _ in discovery()})
        self.assertEqual(baseline, predict(collect(inputs, review_context=False)))
        review = EvidenceReview(rows, baseline)
        self.assertEqual(len(review.cold_groups(8)), 1)
        lane = review.start(review.cold_groups(8)[0])
        for phase in ("screen", "investigate", "final"):
            raw, evidence = review.frame(lane, phase)
            visible = json.loads(raw)["events"]
            for forbidden in (TOKEN, "fixture.example/archive", "select password_hash", "/uploads/snapshot.php",
                              "source-record-46", "source-record-53"):
                self.assertNotIn(forbidden, raw)
            by_ident = {rows[evidence[event["id"]][0]].ident: event for event in visible}
            for ident, _, role, tactic in actions:
                event = by_ident[ident]
                idx, links = evidence[event["id"]]
                self.assertEqual(event["context"]["role"], role)
                self.assertEqual(event["image_or_command"], "HTTP request to uploaded script")
                self.assertTrue(event["action_or_target"].startswith("Requested "))
                self.assertEqual(event["action_or_target"], event["context"]["observation"])
                self.assertEqual({signal[0] for signal in rows[idx].review_signals}, {tactic})
                self.assertEqual(set(event["action_context"]), links)
                self.assertEqual({rows[evidence[a][0]].ident for a in links}, {"source-record-46", "source-record-53"})

    def test_witness_scope_includes_sensor_client_server_vhost_agent_path_parameter_and_time(self):
        for change in (
            {"_source_path": "data/other-sensor/http.json"}, {"id.orig_h": "192.0.2.19"},
            {"id.resp_h": "192.0.2.45"}, {"id.resp_p": 8080}, {"host": "other.example"},
            {"user_agent": "other-client"}, {"resource": "/uploads/other.php"}, {"query_key": "other"},
            {"status_code": 404}, {"response_body_len": 0},
        ):
            with self.subTest(change=change):
                rows = collect(discovery() + [request("candidate", 5, FETCH, **change)], review_context=True)
                self.assertFalse(any(row.witnesses or row.review_signals for row in rows if row.ident == "candidate"))
        for timestamp, expected in ((-91, False), (-90, True), (94, True), (95, False)):
            with self.subTest(timestamp=timestamp):
                rows = collect(discovery() + [request("candidate", timestamp, FETCH)], review_context=True)
                self.assertEqual(any(row.ident == "candidate" and row.witnesses for row in rows), expected)

    def test_discovery_gate_needs_two_families_one_explicit_and_ninety_second_window(self):
        sets = [
            (discovery(seconds=90), True),
            (discovery(seconds=91), False),
            (discovery(second_vector=["hostname"]), False),
            ([request("one", 0, ["uname"]), request("two", 4, ["id"])], False),
            ([request("one", 0, ["uname", "-r"])], False),
        ]
        for records, expected in sets:
            with self.subTest(records=records):
                rows = collect(records + [request("candidate", 1, FETCH)], review_context=True)
                self.assertEqual(any(row.ident == "candidate" and row.witnesses for row in rows), expected)

    def test_only_the_permitted_tactic_and_verified_witness_reach_output(self):
        inputs = discovery() + [request("fetch", 5, FETCH), request("other-action", 6, ["cat", "/srv/.env"])]
        for tactic, support, accepted in (
            ("TA0011", "verified", True), ("TA0006", "verified", False),
            ("TA0011", "other-action", False), ("TA0011", "self", False), ("TA0011", "e999", False),
            ("TA0011", "source-record-46", False),
        ):
            with self.subTest(tactic=tactic, support=support):
                rows = collect(inputs, review_context=True)
                baseline = predict(rows)
                review_client = Mock()
                proposals = []

                def answer(_system, payload, **kwargs):
                    events = json.loads(payload)["events"]
                    candidate = next((ev for ev in events if ev.get("context", {}).get("role") == "remote-fetch"), None)
                    if candidate is None:
                        return {}
                    neighbor = next(ev["id"] for ev in events if ev.get("context", {}).get("role") == "read-config")
                    citation = {"verified": candidate["action_context"][0], "other-action": neighbor,
                                "self": candidate["id"]}.get(support, support)
                    proposals.append((candidate["id"], citation))
                    return {"findings": [{"confidence": "high", "id": candidate["id"], "tactic": tactic,
                                          "support": [citation]}]}

                review_client.review.side_effect = answer
                with ThreadPoolExecutor(max_workers=1) as pool:
                    result, _ = investigate(rows, baseline, review_client, monotonic() + 12, pool, False, Mock())
                self.assertTrue(proposals)
                if accepted:
                    self.assertEqual(result["ta_physical_ids"][tactic], ["fetch"])
                    self.assertEqual(set(result["physical_id_set"]) - set(baseline["physical_id_set"]), {"fetch"})
                else:
                    self.assertEqual(result, baseline)


class EvidenceSlotTests(unittest.TestCase):
    def test_new_tactic_on_selected_record_needs_its_own_verified_action(self):
        rows = collect(discovery() + [request("fetch", 5, FETCH)], review_context=True)
        index = next(i for i, row in enumerate(rows) if row.ident == "fetch")
        baseline = {"physical_id_set": ["fetch"], "ta_physical_ids": {"TA0002": ["fetch"]}}
        self.assertTrue(rows[index].witnesses)
        self.assertEqual(_merge(rows, baseline, [(index, "TA0011")])["ta_physical_ids"]["TA0011"],
                         ["fetch"])
        self.assertEqual(_merge(rows, baseline, [(index, "TA0005")]), baseline)
        rows[index].witnesses = ()
        self.assertEqual(_merge(rows, baseline, [(index, "TA0011")]), baseline)

    def test_full_slots_only_replaced_by_direct_or_corroborated_evidence_for_same_tactic(self):
        tactic = "TA0007"

        def observed(ident, signals):
            return Observation(ident, BASE_TS, "web", "", "http", ("", ""), (), (), signals)

        for old_strength, new_strength, new_tag, replace in (
            (64, 73, tactic, True), (65, 99, tactic, False), (64, 72, tactic, False),
            (64, 99, "TA0006", False),
        ):
            for corroborated in (False, True):
                with self.subTest(old=old_strength, new=new_strength, tag=new_tag, corroborated=corroborated):
                    ids = ["strong", "old", "strong-2"]
                    rows = [observed(ident, [(tactic, score, "direct")]) for ident, score in zip(ids, (93, old_strength, 80))]
                    rows.append(observed("challenger", []))
                    signals = rows[-1].corroborated_signals if corroborated else rows[-1].signals
                    signals.append((new_tag, new_strength, "observed"))
                    rows[-1].review_signals.append((tactic, 100, "model-priority-only"))
                    baseline = {"physical_id_set": ids.copy(), "ta_physical_ids": {tactic: ids.copy()}}
                    result = _merge(rows, baseline, [(3, tactic), (3, tactic)])
                    self.assertEqual(result["ta_physical_ids"][tactic],
                                     ["strong", "challenger", "strong-2"] if replace else ids)
                    self.assertEqual(result["physical_id_set"], [*ids, "challenger"])
                    self.assertEqual(baseline, {"physical_id_set": ids, "ta_physical_ids": {tactic: ids}})


if __name__ == "__main__":
    unittest.main()

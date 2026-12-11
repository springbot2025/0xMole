from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from oxmole.detection import Observation, collect
from oxmole.direct_review import process_facts, proofs
from oxmole.event import normalize
from oxmole.investigator import EvidenceReview, investigate
from oxmole.scene_review import sparse_operation_packets, synthesis_packets


EMPTY = {"physical_id_set": [], "ta_physical_ids": {}}


def observation():
    facts = (
        ("actor", "mail process"),
        ("operation", "sent message"),
        ("object", "explicit disclosure request with matching attachment"),
    )
    return Observation(
        "source-1",
        100.0,
        "mail",
        "desk",
        "mail",
        ("sent", "attachment"),
        (),
        (),
        [],
        direct_facts=facts,
    )


def proposal(**edits):
    return {
        "id": "e1",
        "tactic": "TA0010",
        "claim": "observed",
        "confidence": "high",
        "basis": {"actor": "mail process", "object": "disclosure request"},
        **edits,
    }


class DirectReviewTests(unittest.TestCase):
    def test_repeated_invocations_share_the_sanitized_projection_only_within_one_scene(
        self,
    ):
        row = {
            "_source_path": "data/desk/ecar.json",
            "hostname": "desk",
            "object": "process",
            "action": "create",
            "properties": {
                "image_path": "c:/apps/test.exe",
                "command_line": "Test.exe /Input sample.bin --password sample-only",
            },
        }
        records = [(str(i), dict(row, timestamp=1650000000 + i)) for i in range(3)]
        rows = collect(records, review_context=True)
        self.assertEqual(len(rows), 3)
        self.assertTrue(rows[0].direct_facts is rows[1].direct_facts)
        self.assertNotIn("sample-only", dict(rows[0].direct_facts)["arguments"])
        self.assertIsNot(
            rows[0].direct_facts,
            collect(records[:1], review_context=True)[0].direct_facts,
        )

    def test_two_fresh_agreeing_field_citations_on_a_single_row(self):
        def run(final):
            client = Mock()
            called = []

            def respond(_system, payload, **options):
                frame = json.loads(payload)
                called.append(frame["phase"])
                self.assertIn("native_facts", frame["events"][0])
                return {"direct": [proposal()] if frame["phase"] == "screen" else final}

            client.review.side_effect = respond
            with ThreadPoolExecutor(max_workers=2) as pool:
                out, _ = investigate(
                    [observation()],
                    EMPTY,
                    client,
                    monotonic() + 15,
                    pool,
                    False,
                    Mock(),
                )
            self.assertEqual(called, ["screen", "final"])
            return out

        self.assertEqual(
            run([proposal()]),
            {
                "physical_id_set": ["source-1"],
                "ta_physical_ids": {"TA0010": ["source-1"]},
            },
        )
        self.assertEqual(
            run([proposal(tactic="TA0002")]),
            {"physical_id_set": ["source-1"], "ta_physical_ids": {}},
        )
        self.assertEqual(
            run([proposal(tactic=None)]),
            {"physical_id_set": ["source-1"], "ta_physical_ids": {}},
        )
        for final in (
            [],
            [proposal(claim="requested")],
            [
                proposal(
                    basis={"actor": "mail process", "object": "matching attachment"}
                )
            ],
            [
                proposal(
                    basis={"actor": "unrecorded actor", "object": "disclosure request"}
                )
            ],
        ):
            self.assertEqual(run(final), EMPTY)

    def test_native_action_is_not_inferred_from_missing_provider_or_unverified_fields(
        self,
    ):
        record = {
            "_source_path": "data/W/ecar.json",
            "object": "PROCESS",
            "action": "CREATE",
            "properties": {
                "image_path": "C:/Apps/test-job.exe",
                "command_line": "test-job.exe /Input sample.bin",
            },
        }
        e = normalize(record)
        f = dict(process_facts(e, record, "process"))
        self.assertEqual(f["operation"], "process creation")
        self.assertEqual(f["actor"], "test-job.exe")
        self.assertIn("/Input", f["arguments"])
        self.assertFalse(
            process_facts(
                e,
                {**record, "properties": {"command_line": "wrong operands"}},
                "process",
            )
        )
        row = observation()
        row.direct_facts = tuple(f.items())
        basis = {"actor": "test-job.exe", "arguments": "sample.bin"}

        def check(finding):
            return list(
                proofs({"direct": [finding]}, [row], {"e1": (0, set())}, {"TA0002"})
            )

        self.assertTrue(
            check(proposal(tactic="TA0002", claim="requested", basis=basis))
        )
        self.assertFalse(
            check(proposal(tactic="TA0002", claim="observed", basis=basis))
        )
        self.assertEqual(
            check(proposal(tactic="TA0002", claim="invoked", basis=basis))[0][0][2],
            "invoked",
        )
        self.assertEqual(
            check(
                proposal(
                    tactic="TA0002",
                    claim="observed",
                    basis={"operation": "process creation", "arguments": "sample.bin"},
                )
            )[0][0][2],
            "invoked",
        )
        self.assertFalse(
            check(
                proposal(
                    tactic="TA0002",
                    claim="requested",
                    basis={"actor": "test-job.exe", "arguments": "test-job.exe"},
                )
            )
        )
        self.assertFalse(
            check(
                proposal(
                    tactic="TA0002",
                    claim="requested",
                    basis={"actor": "test-job.exe", "arguments": "test-job"},
                )
            )
        )
        self.assertFalse(
            check(
                proposal(
                    tactic="TA0002",
                    claim="requested",
                    basis={"operation": "process creation", "arguments": "ample.bi"},
                )
            )
        )
        self.assertFalse(
            check(
                proposal(
                    tactic="TA0002",
                    claim="requested",
                    basis={"actor": "test", "context": "fiction"},
                )
            )
        )
        self.assertFalse(
            check(
                proposal(
                    tactic="TA0002",
                    claim="requested",
                    basis={"operation": "process creation", "actor": "test-job.exe"},
                )
            )
        )

    def test_generic_transport_or_attachment_alone_has_no_direct_route(self):
        row = observation()
        row.direct_facts = ()
        self.assertFalse(
            list(
                proofs({"direct": [proposal()]}, [row], {"e1": (0, set())}, {"TA0010"})
            )
        )
        row.direct_facts = (("actor", "mail process"), ("object", "application/pdf"))
        only_type = proposal(
            basis={"actor": "mail process", "object": "application/pdf"}
        )
        self.assertFalse(
            list(proofs({"direct": [only_type]}, [row], {"e1": (0, set())}, {"TA0010"}))
        )

    def test_finding_first_seen_in_final_requires_a_new_blind_operand_check(self):
        records = [observation(), replace(observation(), ident="source-2")]
        for verified, expected in (
            (True, ["source-1", "source-2"]),
            (False, ["source-1"]),
        ):
            calls = []

            def respond(system, payload, **kwargs):
                frame = json.loads(payload)
                calls.append(frame["phase"])
                if "prior model findings" in system:
                    self.assertTrue(
                        all(
                            "signals" not in e and "selected" not in e
                            for e in frame["events"]
                        )
                    )
                    return {"direct": [proposal(id="e2")] if verified else []}
                return {
                    "direct": [proposal()]
                    if frame["phase"] == "screen"
                    else [proposal(), proposal(id="e2")]
                }

            client = Mock()
            client.review.side_effect = respond
            with (
                patch(
                    "oxmole.investigator.survey_packets",
                    return_value=[[0, 1]],
                ),
                ThreadPoolExecutor(max_workers=2) as pool,
            ):
                out, stats = investigate(
                    records, EMPTY, client, monotonic() + 18, pool, False, Mock()
                )
            self.assertEqual(calls, ["screen", "final", "final"])
            self.assertEqual(stats["late_direct_checks"], 1)
            self.assertEqual(out["physical_id_set"], expected)

    def test_synthesis_uses_complementary_lanes_in_one_source_scope(self):
        first = observation()
        second = replace(first, ident="source-2", timestamp=105.0, operation="reply")
        remote = replace(first, ident="remote", host="other")
        mixed = replace(first, ident="other-source", source="web")
        review = EvidenceReview([first, second, remote, mixed], EMPTY)
        lanes = [review.start([i]) for i in range(4)]
        self.assertEqual(synthesis_packets(review, lanes, 2), [[0, 1]])
        self.assertEqual(synthesis_packets(review, [lanes[0], lanes[2]], 2), [])
        self.assertEqual(
            synthesis_packets(review, [review.start([0, 1]), lanes[2]], 2), []
        )
        _, aliases = review.frame(review.start([0, 1]), "screen")
        self.assertEqual(aliases, {"e1": (0, set()), "e2": (1, set())})

    def test_sparse_coverage_preserves_each_remaining_native_action_once(self):
        rows = [
            replace(
                observation(), ident=str(i), timestamp=100 + i, host=f"host-{i // 4}"
            )
            for i in range(20)
        ]
        rows[3] = replace(
            rows[3],
            direct_facts=(),
            native_observation=("file/read", ("actor", "file read")),
        )
        rows[6] = replace(rows[6], direct_facts=())
        review = EvidenceReview(rows, EMPTY)
        groups = sparse_operation_packets(review, [review.start([0, 1, 2])])
        self.assertEqual(
            sorted(i for packet in groups for i in packet),
            [i for i in range(3, 20) if i != 6],
        )
        self.assertTrue(all(len(packet) <= 8 for packet in groups))
        for group in groups:
            self.assertTrue(
                all(
                    not links
                    for _, links in review.frame(review.start(group), "screen")[
                        1
                    ].values()
                )
            )

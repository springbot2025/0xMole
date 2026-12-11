import unittest

from oxmole.detection import collect
from oxmole.investigator import EvidenceReview
from oxmole.scene_review import survey_packets


EMPTY = {"physical_id_set": [], "ta_physical_ids": {}}
BASE = 1700000000
ACTOR = "12345678-1234-1234-1234-123456789abc"
FILE = "abcdef01-1234-1234-1234-123456789abc"


def ecar(kind, action, when, **options):
    row = {
        "_source_path": "data/node/ecar.json",
        "hostname": "desk.corp",
        "timestamp": BASE + when,
        "object": kind,
        "action": action,
        "actorID": ACTOR,
        "objectID": FILE,
        "properties": {
            "image_path": "c:/apps/worker.exe",
            "parent_image_path": "c:/apps/worker.exe",
            "file_path": "c:/users/public/output.zip",
            "command_line": "worker.exe sample.txt",
        },
    }
    row.update(options)
    return row


def zeek(kind, when, **options):
    return {"_source_path": "data/tap/" + kind + ".json", "ts": BASE + when, **options}


def edges(records):
    rows = collect(records.items(), review_context=True)
    review = EvidenceReview(rows, EMPTY)
    result = {}
    for i, r in enumerate(rows):
        for j, rel in review.neighbors(i).items():
            if review.supports(i, j, rel):
                result[r.ident, rows[j].ident] = rel
    return review, result


class OriginalOperationLinks(unittest.TestCase):
    def test_same_native_performer_and_original_file_lifecycle(self):
        source = {
            "cmd": ecar("SHELL", "COMMAND", 1),
            "child": ecar("PROCESS", "CREATE", 12),
            "write": ecar("FILE", "CREATE", 31),
            "read": ecar("FILE", "READ", 42),
        }
        _, linked = edges(source)
        self.assertEqual(linked["cmd", "child"], "same-native-performer")
        self.assertEqual(linked["write", "read"], "created-file-read")
        for patch in (
            {"_source_path": "data/other/ecar.json"},
            {"hostname": "other"},
            {"objectID": ACTOR},
        ):
            changed = source | {"read": source["read"] | patch}
            self.assertNotEqual(
                edges(changed)[1].get(("write", "read")), "created-file-read"
            )
        self.assertNotEqual(
            edges(source | {"new": ecar("FILE", "RENAME", 36)})[1].get(
                ("write", "read")
            ),
            "created-file-read",
        )

    def test_pe_header_links_unique_analyzed_file_only(self):
        source = {
            "header": zeek(
                "pe", 3, id="FxAb2", machine="AMD64", is_exe=True, has_cert_table=False
            ),
            "file": zeek(
                "files",
                1,
                fuid="FxAb2",
                uid="CC",
                source="HTTP",
                mime_type="application/x-dosexec",
                is_orig=False,
                seen_bytes=25,
                analyzers=["PE"],
            ),
        }
        review, linked = edges(source)
        self.assertEqual(linked["header", "file"], "analyzed-portable-executable")
        self.assertTrue(survey_packets(review, set(), 1))
        for change in ({"id": "Fxab2"}, {"sensor": "another"}, {"ts": BASE + 700}):
            self.assertNotIn(
                ("header", "file"),
                edges(source | {"header": source["header"] | change})[1],
            )
        self.assertNotIn(
            ("header", "file"), edges(source | {"another_header": source["header"]})[1]
        )

    def test_mail_transaction_cites_actual_file_and_connection_ids(self):
        source = {
            "smtp": zeek(
                "smtp",
                4,
                uid="C1",
                trans_depth=2,
                fuids=["F1"],
                last_reply="250 accepted",
                subject="confidential free text",
            ),
            "file": zeek(
                "files",
                6,
                uid="C1",
                fuid="F1",
                source="SMTP",
                mime_type="application/pdf",
            ),
        }
        review, linked = edges(source)
        self.assertEqual(linked["smtp", "file"], "mail-attachment-record")
        self.assertNotIn("confidential", str(review.rows[0].activity))
        for change in (
            {"uid": "C2"},
            {"fuids": ["f1"]},
            {"fuids": ["F1", "F1"]},
            {"sensor": "elsewhere"},
        ):
            self.assertNotIn(
                ("smtp", "file"), edges(source | {"smtp": source["smtp"] | change})[1]
            )

    def test_rpc_operation_requires_one_complete_native_transport_tuple(self):
        route = {
            "uid": "Crr",
            "id.orig_h": "10.1.0.8",
            "id.resp_h": "10.1.0.9",
            "id.orig_p": 43902,
            "id.resp_p": 49160,
        }
        source = {
            "rpc": zeek(
                "dce_rpc", 14, **route, endpoint="drsuapi", operation="DRSGetNCChanges"
            ),
            "flow": zeek(
                "conn",
                10,
                **route,
                proto="tcp",
                service="dce_rpc",
                conn_state="SF",
                duration=10,
            ),
        }
        review, linked = edges(source)
        self.assertEqual(linked["rpc", "flow"], "rpc-on-observed-connection")
        self.assertFalse(
            any(r.direct_facts or r.corroborated_signals for r in review.rows)
        )
        for change in (
            {"id.orig_p": 48000},
            {"uid": "CRr"},
            {"ts": BASE + 40},
            {"sensor": "west"},
        ):
            self.assertNotEqual(
                edges(source | {"rpc": source["rpc"] | change})[1].get(("rpc", "flow")),
                "rpc-on-observed-connection",
            )

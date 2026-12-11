import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
from unittest.mock import Mock

from oxmole.detection import Observation
from oxmole.investigator import EvidenceReview, investigate
from oxmole.investigation_coverage import coverage_packets
from oxmole.investigation_tools import visible_fields
from oxmole.scene_review import survey_packets
from oxmole.detection import _keys
from oxmole.event import normalize


def sample():
    host = "node.example"
    executable = r"c:\test\collector.exe"
    writer = r"c:\temp\invoice.pdf.exe"
    artifact = ("artifact", host, executable.replace("\\", "/"))
    owner = ("guid", host, "111")
    return [
        Observation("start", 100., "windows", host, "process", (writer, writer), (owner,), (), []),
        Observation("write", 101., "windows", host, "file", (writer, executable), (owner, artifact), (), [],
                    operation="file-create"),
        Observation("launch", 102., "windows", host, "process", (executable, "--token fixture-secret"), (artifact,), (), []),
    ]


EMPTY = {"physical_id_set": [], "ta_physical_ids": {}}


class InvestigationCoverage(unittest.TestCase):
    def test_scene_survey_finds_a_separate_process_and_effect_without_a_rule(self):
        def process_pair(host, now):
            owner = ("guid",host,"6ac8f486-8cab-46dc-a586-32e3a03bbcff")
            return [
                Observation(host+"-process", now, "windows", host, "process", ("utility.exe","inspect"),
                            (owner,), (), [], host_identity=host),
                Observation(host+"-effect", now+3, "windows", host, "file", ("utility.exe","audit.txt"),
                            (owner,), (), [], host_identity=host)]
        rows = process_pair("front", 110.) + process_pair("back", 110.)
        reviewer = EvidenceReview(rows, EMPTY)
        self.assertEqual(survey_packets(reviewer, {0}, 1), [[3,2]])
        self.assertFalse(survey_packets(reviewer, {0,2}, 1))
        self.assertFalse(survey_packets(EvidenceReview(rows*129,EMPTY),set(),1))
    def test_zeek_identifiers_keep_case_object_namespace_and_sensor(self):
        def ids(name, directory="Tap", sensor="East", **fields):
            event = normalize({"_source_path": f"data/{directory}/{name}.json",
                               "observer": {"name": sensor}, **fields})
            return {k for k in _keys(event, name, use_account=True)[0] if k[0] == "zeek"}
        wire = ids("conn", uid="C4Ab")
        self.assertTrue(wire)
        self.assertEqual(wire, ids("files", conn_uids=["C4Ab"]))
        for other in (ids("http", uid="C4aB"), ids("files", fuid="C4Ab"),
                      ids("conn", sensor="West", uid="C4Ab"), ids("conn", directory="tap", uid="C4Ab"),
                      ids("conn", uid="-"), ids("conn", uid="C4Ab C4aB")):
            self.assertFalse(wire & other)
        self.assertEqual(ids("ssl", cert_chain_fuids=["FaX"]), ids("x509", id="FaX"))
        self.assertNotEqual(ids("ssl", cert_chain_fuids=["FaX"]), ids("x509", id="FAx"))
    def test_material_windows_path_and_writer_identity(self):
        rows = sample()
        reviewer = EvidenceReview(rows, EMPTY)
        [group] = coverage_packets(reviewer, set(), 2)
        self.assertEqual(set(group), {0, 1, 2})
        self.assertFalse(coverage_packets(reviewer, {0,1,2}, 2))
        rows[1].timestamp = 103.
        self.assertFalse(coverage_packets(EvidenceReview(rows, EMPTY), set(), 2))

    def test_unexecuted_staging_files_cannot_hide_a_later_verified_pair(self):
        rows = sample()
        # Make the positive writer ordinary so its filename carries no priority.
        rows[0].activity = ("writer.exe","writer.exe")
        rows[1].activity = ("writer.exe",rows[1].activity[1])
        noise = [Observation(str(i),100., "windows", "node.example", "file",
                             ("writer.exe",f"c:/temp/never-ran-{i}.exe"),(),(),[],operation="file-create")
                 for i in range(160)]
        combined = noise + rows
        out = coverage_packets(EvidenceReview(combined,EMPTY),set(),2)
        self.assertEqual({combined[i].ident for g in out for i in g}, {"start","write","launch"})
        removed = Observation("gone",101.5,"windows","node.example","file",rows[1].activity,
                              rows[1].keys,(),[],operation="file-delete")
        self.assertFalse(coverage_packets(EvidenceReview([*combined,removed],EMPTY),set(),2))

    def test_review_stream_limit_applies_to_candidates_and_counts_untyped_mirrors(self):
        from oxmole.investigation_coverage import _review_streams
        def http(key, mime="text/css"):
            return Observation(key[-1],100.,"zeek","","http",("GET",mime),(),(),[],review_keys=(key,))
        good = ("zeek-file-response","s","Fz","Cz")
        pair = [http(good, "application/x-dosexec"),
                Observation("file",101.,"zeek","","files",("file","unknown"),(),(),[],review_keys=(good,))]
        background = [http(("zeek-file-response","s",f"F{i}",f"C{i}")) for i in range(8)]
        for data in (background+pair, list(reversed(background+pair))):
            self.assertEqual(set(_review_streams(data,limit=2)), {good})
            self.assertEqual(len(coverage_packets(EvidenceReview(data,EMPTY),set(),2)),1)
        self.assertFalse(coverage_packets(EvidenceReview(background+pair+[http(good)],EMPTY),set(),2))

    def test_findings_in_unseeded_packets_require_second_judgment(self):
        def run(confirm):
            client = Mock()
            def answer(_system, payload, **_):
                frame = json.loads(payload)
                self.assertNotIn("fixture-secret", payload)
                if frame["phase"] == "final" and not confirm:
                    return {"findings": []}
                return {"findings": [{"id":"e3", "support":["e2"], "tactic":"TA0010", "confidence":"high"}]}
            client.review.side_effect = answer
            with ThreadPoolExecutor(max_workers=2) as executor:
                return investigate(sample(), EMPTY, client, monotonic()+10, executor, False, Mock())
        result, stats = run(True)
        self.assertEqual(stats["unseeded_source_packets"], 1)
        self.assertEqual(result["physical_id_set"], ["launch"])
        self.assertEqual(run(False)[0], EMPTY)

    def test_two_cited_record_only_votes_do_not_invent_a_tactic(self):
        def run(disagree=False, cite=True):
            client = Mock()
            def review(_prompt, payload, **kwargs):
                final = json.loads(payload)["phase"] == "final"
                return {"findings":[{"id":"e3", "support":["e2" if cite else "e3"],
                                     "tactic":"TA0002" if disagree and final else "", "confidence":"high"}]}
            client.review.side_effect = review
            with ThreadPoolExecutor(2) as ex:
                return investigate(sample(), EMPTY, client, monotonic()+10, ex, False, Mock())[0]
        self.assertEqual(run(), {"physical_id_set":["launch"], "ta_physical_ids":{}})
        self.assertEqual(run(True), EMPTY)
        self.assertEqual(run(cite=False), EMPTY)

    def test_share_only_the_option_semantics(self):
        row = sample()[2]
        row.activity = ("transfer.exe", '-ftppass "fixture private" --password=secret ftp://demo:example@remote.test')
        content = visible_fields(row)[1]
        for password in ("fixture", "private", "secret", "example@"):
            self.assertNotIn(password, content)
        self.assertIn("remote.test", content)

    def test_transient_screen_failure_retries_the_unclassified_chain(self):
        client = Mock()
        phases = []
        def answer(_system, payload, **_):
            phases.append(json.loads(payload)["phase"])
            if len(phases) == 1:
                return None
            return {"findings": [{"id":"e3", "support":["e2"], "tactic":"TA0010", "confidence":"high"}]}
        client.review.side_effect = answer
        with ThreadPoolExecutor(max_workers=2) as executor:
            result, _ = investigate(sample(), EMPTY, client, monotonic()+30, executor, False, Mock())
        self.assertEqual(phases, ["screen", "screen", "final"])
        self.assertEqual(result["physical_id_set"], ["launch"])

    def test_http_uses_exact_request_file_connection_and_sensor(self):
        key = ("zeek-file-response", "sensor", "file-a", "conn-a")
        rows = [Observation("http", 200., "zeek", "", "http", ("GET", "application/zip"), (), (), [], review_keys=(key,)),
                Observation("file", 201., "zeek", "", "files", ("file", "application/zip"), (), (), [], review_keys=(key,))]
        reviewer = EvidenceReview(rows, EMPTY)
        self.assertEqual(coverage_packets(reviewer, set(), 2), [[0,1]])
        self.assertEqual(reviewer.neighbors(0)[1], "http-response-file")
        rows[1].review_keys = (key[:-1] + ("other",),)
        self.assertFalse(coverage_packets(EvidenceReview(rows, EMPTY), set(), 2))

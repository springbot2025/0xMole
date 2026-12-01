import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from submission_agent.data_pipeline import EventRepository, event_review_summary, load_scenario


class DataTests(unittest.TestCase):
    def load_fixture(self, files, index):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in files.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            (root / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")
            events = load_scenario(root, root / "events.sqlite")
            with closing(sqlite3.connect(root / "events.sqlite")) as connection:
                stored = {row[0]: json.loads(row[1]) for row in connection.execute(
                    "SELECT physical_id,event_json FROM events")}
            return events, stored

    def test_original_ids_locations_raw_and_sqlite_are_preserved(self):
        sample = Path(__file__).resolve().parents[1] / "sample" / "SYNTHETIC"
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "events.sqlite"
            events = load_scenario(sample, db)
            self.assertEqual(len(events), 8)
            self.assertEqual(events[0].physical_id, "pr-demo-001")
            self.assertEqual(events[0].linenumber, 1)
            self.assertIn("EncodedCommand", events[0].raw["CommandLine"])
            self.assertEqual(events[0].process_key, events[1].process_key)
            self.assertNotEqual(events[0].process_key, events[7].process_key)
            with closing(sqlite3.connect(db)) as connection:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], 8)

    def test_review_summary_prioritizes_module_context_within_utf8_budget(self):
        sample = Path(__file__).resolve().parents[1] / "sample" / "SYNTHETIC"
        event = replace(load_scenario(sample)[0], event_type="module", raw={
            "SourceType": "sysmon", "EventID": 7, "Image": "C:/app.exe",
            "ImageLoaded": "C:/modules/library.dll", "CommandLine": "命令" * 160,
            "Message": "文本" * 160, "Request": "请求" * 160, "raw_text": "unmapped input",
        })
        summary = event_review_summary(event)
        self.assertTrue(summary.startswith("source=sysmon | type=module | EventID=7"))
        self.assertIn("ImageLoaded=C:/modules/library.dll", summary)
        self.assertIn("Image=C:/app.exe", summary)
        self.assertIn("CommandLine=命令", summary)
        self.assertNotIn("unmapped input", summary)
        self.assertLessEqual(len(summary.encode("utf-8")), 450)

    def test_rejects_location_outside_scenario(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "data").mkdir()
            (root / "Label_Index.json").write_text(json.dumps({
                "pr-test": {"filepath": "../outside.json", "linenumber": 1}}))
            with self.assertRaises(ValueError):
                load_scenario(root, root / "events.sqlite")

    def test_rejects_zero_based_line_number(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "data").mkdir()
            (root / "Label_Index.json").write_text(json.dumps({
                "pr-test": {"filepath": "data/test.json", "linenumber": 0}}))
            with self.assertRaisesRegex(ValueError, "1-based"):
                load_scenario(root, root / "events.sqlite")

    def test_xml_uses_event_position_and_preserves_original_only_in_sqlite(self):
        def block(event_id, image):
            return f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System><EventID>{event_id}</EventID><EventRecordID>999</EventRecordID>
              <Computer>host.example.invalid</Computer><Channel>Microsoft-Windows-Sysmon/Operational</Channel>
              <TimeCreated SystemTime="2023-12-29T15:00:00.1234567Z"/></System>
              <EventData><Data Name="Image">{image}</Data><Data Name="CommandLine">powershell.exe -EncodedCommand AA</Data>
              <Data Name="ProcessGuid">guid-1</Data><Data Name="ParentProcessGuid">parent-1</Data></EventData></Event>'''
        content = "<Events>" + block(5, "notepad.exe") + block(1, "powershell.exe") + "</Events>"
        events, stored = self.load_fixture({"data/events.xml": content}, {
            "pr-xml": {"filepath": "data/events.xml", "linenumber": 2}})
        event = events[0]
        self.assertEqual(event.event_type, "process")
        self.assertEqual(event.raw["Image"], "powershell.exe")
        self.assertEqual(event.process_key, "host.example.invalid:guid-1")
        self.assertIsNotNone(event.timestamp)
        self.assertNotIn("raw_text", event.raw)
        self.assertIn("<Event", stored["pr-xml"]["raw"]["raw_text"])
        self.assertNotIn("notepad.exe", stored["pr-xml"]["raw"]["raw_text"])

    def test_ecar_field_aliases_ms_timestamp_and_no_flow_process_guess(self):
        process = {"timestamp_ms": 1703862000045, "hostname": "host", "object": "PROCESS",
                   "action": "CREATE", "objectID": "uuid-process", "actorID": "uuid-parent",
                   "properties": {"command_line": "powershell.exe -EncodedCommand AA",
                                  "image_path": "powershell.exe"}}
        flow = {"timestamp_ms": 1703862001045, "hostname": "host", "object": "FLOW",
                "action": "CONNECT", "objectID": "uuid-connection", "pid": 12,
                "properties": {"dst_ip": "192.0.2.1", "dst_port": "443"}}
        linked_flow = {**flow, "actorID": "uuid-process"}
        records = "\n".join(map(json.dumps, (process, flow, linked_flow)))
        events, stored = self.load_fixture({"data/ecar.json": records}, {
            "pr-process": {"filepath": "data/ecar.json", "linenumber": 1},
            "pr-flow": {"filepath": "data/ecar.json", "linenumber": 2},
            "pr-linked-flow": {"filepath": "data/ecar.json", "linenumber": 3}})
        self.assertEqual(events[0].raw["EventID"], 1)
        self.assertEqual(events[0].raw["Image"], "powershell.exe")
        self.assertTrue(events[0].timestamp.startswith("2023-12-29T15:00:00.045"))
        self.assertEqual(events[0].process_key, "host:uuid-process")
        self.assertIsNone(events[1].process_key)
        self.assertEqual(events[1].dst_ip, "192.0.2.1")
        self.assertEqual(events[2].process_key, events[0].process_key)
        self.assertEqual(stored["pr-process"]["raw"], process)

    def test_zeek_and_plain_text_are_preserved_without_invented_process(self):
        zeek = {"ts": 1703862000.5, "uid": "connection-1", "id.resp_h": "192.0.2.1"}
        events, stored = self.load_fixture({"data/conn.json": json.dumps(zeek),
                                           "data/syslog.log": "first line\nsecond line\n"}, {
            "pr-zeek": {"filepath": "data/conn.json", "linenumber": 1},
            "pr-text": {"filepath": "data/syslog.log", "linenumber": 2}})
        self.assertIsNone(events[0].process_key)
        self.assertIsNotNone(events[0].timestamp)
        self.assertEqual(stored["pr-text"]["raw"]["raw_text"], "second line")

    def test_repository_keeps_cross_source_references_and_duplicate_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {
                "host/ecar.json": json.dumps({"timestamp_ms": 1703862000000, "hostname": "host", "principal": "user",
                    "object": "PROCESS", "action": "TERMINATE", "objectID": "process-1",
                    "properties": {"session_id": "42"}}),
                "host/syslog.log": "<86>1 2023-12-29T15:00:00Z host systemd-logind 100 - - New session 42 of user user.",
                "sensor/ssl.json": json.dumps({"ts": 1703862000, "uid": "conn-1", "cert_chain_fuids": ["file-1"]}),
                "sensor/files.json": json.dumps({"ts": 1703862000, "fuid": "file-1", "conn_uids": ["conn-1"]}),
                "sensor/x509.json": json.dumps({"ts": 1703862000, "id": "file-1"}),
                "host/bash_history/user.bash_history": "#1703862000\nfirst command\ncontinued\n#1703862001\nsecond command",
            }
            index = {}
            for name, content in files.items():
                p = root / "data" / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content)
                index[name] = {"filepath": f"data/{name}", "linenumber": 1}
            index["duplicate"] = index["host/ecar.json"]
            index["next-command"] = {**index["host/bash_history/user.bash_history"], "linenumber": 2}
            (root / "Label_Index.json").write_text(json.dumps(index))
            load_scenario(root, root / "events.sqlite")
            repo = EventRepository(root / "events.sqlite")
            self.assertEqual(repo.evidence_ids_at("data/host/ecar.json", 1), ["duplicate", "host/ecar.json"])
            self.assertEqual(repo.get_by_physical_id("duplicate").event_type, "process_exit")
            self.assertEqual(repo.get_by_physical_id("next-command").command_line, "second command")
            self.assertEqual(repo.get_by_physical_id("host/bash_history/user.bash_history").command_line, "first command\ncontinued")
            self.assertEqual({e.physical_id for e in repo.search(entity=("session", "host:42"))},
                             {"duplicate", "host/ecar.json", "host/syslog.log"})
            self.assertEqual({e.physical_id for e in repo.search(entity=("zeek_fuid", "data/sensor:file-1"))},
                             {"sensor/x509.json", "sensor/files.json", "sensor/ssl.json"})
            self.assertEqual({e.physical_id for e in repo.search(entity=("zeek_uid", "data/sensor:conn-1"))},
                             {"sensor/files.json", "sensor/ssl.json"})
            self.assertEqual(repo.get_evidence("host/syslog.log")["raw"]["raw_text"], files["host/syslog.log"])

    def test_malformed_record_does_not_erase_other_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "data").mkdir()
            (root / "data/events.json").write_text('{\n{"EventID": 1, "Computer": "host"}\n')
            (root / "Label_Index.json").write_text(json.dumps({
                f"pr-{n}": {"filepath": "data/events.json", "linenumber": n} for n in (1, 2)}))
            db = root / "events.sqlite"
            self.assertEqual([e.physical_id for e in load_scenario(root, db)], ["pr-2"])
            with closing(sqlite3.connect(db)) as connection:
                self.assertEqual(connection.execute("SELECT physical_id FROM load_errors").fetchall(), [("pr-1",)])

    def test_unsupported_extension_fails_explicitly(self):
        with self.assertRaisesRegex(ValueError, "unsupported log format"):
            self.load_fixture({"data/events.bin": "unsupported"}, {
                "pr-bin": {"filepath": "data/events.bin", "linenumber": 1}})


if __name__ == "__main__":
    unittest.main()

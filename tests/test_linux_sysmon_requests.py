import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
from xml.etree import ElementTree as ET

from oxmole.detection import Observation, collect, predict
from oxmole.event import normalize
from oxmole.investigator import investigate
from oxmole.linux_sysmon import history_request


def record(command="cat /home/Alice/.bash_history", user="root", image="/usr/bin/cat",
           provider="Linux-Sysmon", channel="Linux-Sysmon/Operational", path="audit.xml",
           cwd="/home/Alice", extra=()):
    xml = ET.Element("Event")
    system = ET.SubElement(xml, "System")
    ET.SubElement(system, "Provider", Name=provider)
    for field, value in [("EventID", "1"), ("Channel", channel), ("Computer", "linux.lab"),
                         ("EventRecordID", "333")]:
        ET.SubElement(system, field).text = value
    ET.SubElement(system, "TimeCreated", SystemTime="2026-04-02T00:00:00Z")
    data = ET.SubElement(xml, "EventData")
    for field, value in [("Image", image), ("CommandLine", command), ("ProcessId", "101"),
                         ("User", user), ("UtcTime", "2026-04-01 23:00:00.000"),
                         ("CurrentDirectory", cwd), *extra]:
        ET.SubElement(data, "Data", Name=field).text = value
    return {"_source_path": "data/node/" + path, "raw_text": ET.tostring(xml, encoding="unicode")}


class LinuxSysmonRequest(unittest.TestCase):
    def test_provider_identity_and_posix_case_survive_xml_and_native_syslog(self):
        data = record()
        for prefix in ("", "Apr  2 00:00:00 linux sysmon[321]: ", "<14>1 2026-04-02T00:00:00Z linux sysmon 321 - - "):
            doc = data if not prefix else {**data, "_source_path": "data/node/syslog",
                                           "raw_text": prefix + data["raw_text"]}
            event = normalize(doc)
            self.assertEqual((event.source, event.object_type, event.command, history_request(event)),
                             ("linux-sysmon", "process", "cat /home/Alice/.bash_history", "/home/Alice/.bash_history"))
            self.assertEqual(event.timestamp, 1775084400.0)
        event = normalize(record(command="head -n 2 .bash_history", image="/usr/bin/head"))
        self.assertEqual(history_request(event), "/home/Alice/.bash_history")

    def test_other_provider_eventdata_and_ordinary_history_maintenance(self):
        forged = record(provider="Other", extra=[("Provider", "Linux-Sysmon")])
        self.assertEqual(normalize(forged).source, "windows")
        self.assertEqual(normalize(record(channel="Other")).source, "windows")
        for doc in (record(user="Alice"), record(command="cat /home/Alice/.BASH_HISTORY"),
                    record(image="/tmp/cat"), record(command="cat --help /home/Alice/.bash_history"),
                    record(command="cat /home/Alice/../Bob/.bash_history"), record(image="/usr/bin/bash"),
                    record(command="cat /home/Alice/.bash_history | logger"),
                    record(command="cat .bash_history", cwd="/tmp")):
            self.assertFalse(history_request(normalize(doc)))

    def test_single_observed_request_reaches_model_without_mutual_citation(self):
        records = [("first", record()), ("duplicate", record())]
        rows = collect(records, True)
        baseline = predict([row for row in rows if not row.review_only])
        packets = []
        class Client:
            def review(self, _, payload, **kwargs):
                frame = json.loads(payload)
                packets.append(frame)
                return {"findings": [{"id": "e1", "support": ["e1"], "tactic": "TA0006", "confidence": "high"}]}
        with ThreadPoolExecutor(max_workers=1) as pool:
            final, _ = investigate(rows, baseline, Client(), monotonic()+10, pool, False, None)
        self.assertEqual([r.ident for r in rows], ["first"])
        self.assertEqual([p["phase"] for p in packets], ["screen"])
        event, = packets[0]["events"]
        self.assertEqual((event["source"], event["action_or_target"], event["links"]),
                         ("linux-sysmon", "/home/Alice/.bash_history", []))
        self.assertEqual(final, {"physical_id_set": [], "ta_physical_ids": {}})
        self.assertEqual(final, predict(collect(records, False)))

    def test_known_request_gets_a_screen_inside_a_saturated_scene_budget(self):
        rows = collect([("request", record())], True)
        rows.extend(Observation(str(i), 10., "test", "linux", "file", ("item", str(i)),
                                (), (), [("TA0009", 60, f"cue-{i}")], host_identity="linux.lab")
                    for i in range(64))
        baseline = predict([])
        seen = []
        class Client:
            def review(self, _, payload, **kwargs):
                packet = json.loads(payload)
                seen.append(any(e.get("context", {}).get("role") == "linux-history-request"
                                for e in packet["events"]))
                return {}
        for large, limit in ((False, 6), (True, 12)):
            seen.clear()
            with ThreadPoolExecutor(max_workers=1) as pool:
                _, stats = investigate(rows, baseline, Client(), monotonic()+10, pool, large, None)
            self.assertEqual(stats["screen_batches"], limit)
            self.assertEqual(sum(seen), 1)
            self.assertEqual(stats["fragment_screens"], 0)

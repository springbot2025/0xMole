import unittest
from dataclasses import replace

from submission_agent.correlation import EvidenceIndex
from submission_agent.detection import analyze
from submission_agent.detection.windows import correlate_windows_object_access, enrich_windows
from submission_agent.domain import Event
from submission_agent.scoring import HIGH_CONFIDENCE


def _record(physical_id, kind, source, seconds, **fields):
    return Event(physical_id, "data/workstation/log.jsonl", 1,
                 f"2026-12-01T00:00:{seconds:02}Z", "workstation", None, None,
                 kind, None, None, {"SourceType": source, "ProcessId": 42,
                                    "Image": "C:/apps/worker.exe", **fields})


def _candidate(event, seed, score, source):
    return {"physical_id": event.physical_id, "source": source, "score": score,
            "evidence_ids": [event.physical_id, seed.physical_id],
            "action_id": "corroborated:" + event.event_type, "tactics": []}


class WindowsEnrichmentTests(unittest.TestCase):
    def test_requires_selected_chain_and_exact_artifact_match(self):
        root = _record("root", "process", "ecar", 1)
        write = _record("write", "file", "ecar", 5, object="FILE", action="CREATE",
                        FilePath="C:/apps/config.dat")
        peer = _record("peer", "other", "sysmon", 6, EventID=11, TargetFilename="c:\\apps\\config.dat")
        old = replace(peer, physical_id="old", timestamp="2026-12-01T00:00:22Z")
        other_host = replace(peer, physical_id="other-host", hostname="other")
        other_pid = replace(peer, physical_id="other-pid", raw={**peer.raw, "ProcessId": 43})
        unrelated = replace(peer, physical_id="unrelated", raw={**peer.raw, "TargetFilename": "C:/apps/other.dat"})
        events = [root, write, peer, old, other_host, other_pid, unrelated]
        by_id = {event.physical_id: event for event in events}
        candidates = {"root": _candidate(root, root, 0.92, "artifact_correlation"),
                      "write": _candidate(write, root, 0.77, "artifact_correlation")}
        added = {}

        def add(event, score, source, reason, **kwargs):
            added[event.physical_id] = (score, kwargs["evidence"][0].physical_id)

        index = EvidenceIndex(events)
        enrich_windows(events, by_id, candidates, index, set(), add)
        self.assertEqual(added, {})
        enrich_windows(events, by_id, candidates, index, {"root"}, add)
        self.assertEqual(added, {"write": (HIGH_CONFIDENCE, "peer"), "peer": (HIGH_CONFIDENCE, "write")})

    def test_corroborates_windows_birth_exit_and_logon(self):
        program = "C:/Users/operator/Downloads/worker.exe"
        root = _record("root", "process", "ecar", 5, ProcessGuid="worker", Image=program,
                       User="operator", LogonId="0x72")
        process = _record("birth-peer", "process", "windows_security", 6, Image=program)
        child = replace(_record("child", "process", "ecar", 7, ProcessId=84, Image="C:/Windows/System32/cmd.exe"),
                        parent_process_key="workstation:worker")
        exit_event = _record("exit", "process_exit", "ecar", 20, ProcessGuid="worker", Image=program)
        exit_peer = _record("exit-peer", "process_exit", "windows_security", 21, Image=program)
        login = _record("login", "session", "ecar", 2, action="LOGIN", User="operator", LogonId="0x72")
        login_peer = _record("login-peer", "session", "windows_security", 1,
                             EventID=4624, User="OPERATOR", LogonId="0x72")
        for audit_time in ("2026-12-01T00:00:01Z", "2026-12-01T00:00:03Z"):
            events = [root, process, child, exit_event, exit_peer, login, replace(login_peer, timestamp=audit_time)]
            self.assertEqual(set(analyze(events, [])["prediction"]["physical_id_set"]),
                             {event.physical_id for event in events})


class WindowsObjectAccessTests(unittest.TestCase):
    def test_object_evidence_uses_current_process_instance(self):
        start = _record("start", "process", "windows_security", 1, EventID=4688)
        read = _record("read", "file", "windows_security", 5, EventID=4663,
                       AccessMask="0x1", FilePath="C:/data/report.pdf")
        second = replace(read, physical_id="second", raw={**read.raw, "FilePath": "C:/data/backup.zip"})
        added = []

        def add(event, score, source, reason, **kwargs):
            added.append((event.physical_id, [peer.physical_id for peer in kwargs["evidence"]]))

        events = [start, read, second]
        correlate_windows_object_access(events, EvidenceIndex(events), {"start": {"score": 0.65}}, add)
        self.assertEqual(added, [("read", ["start", "second"])])
        added.clear()
        reused = _record("new", "process", "windows_security", 3, EventID=4688)
        with_reuse = [*events, reused]
        correlate_windows_object_access(with_reuse, EvidenceIndex(with_reuse), {"start": {"score": 0.65}}, add)
        self.assertEqual(added, [])

    def test_file_access_can_seed_candidate_with_device_path_connection(self):
        program = "C:/Users/operator/Downloads/worker.exe"
        start = _record("start", "process", "windows_security", 1, EventID=4688, Image=program)
        first = _record("read", "file", "windows_security", 4, EventID=4663, Image=program,
                        AccessMask="0x1", FilePath="C:/data/report.pdf")
        second = replace(first, physical_id="second", raw={**first.raw, "FilePath": "C:/data/backup.zip"})
        flow = replace(_record("flow", "network", "windows_security", 5, EventID=5156,
                               Image="/Device/HarddiskVolume3/Users/operator/Downloads/worker.exe"),
                       dst_ip="192.0.2.1")
        added = {}

        def add(event, score, source, reason, **kwargs):
            added[event.physical_id] = (score, [peer.physical_id for peer in kwargs["evidence"]])

        events = [start, first, second, flow]
        correlate_windows_object_access(events, EvidenceIndex(events), {}, add)
        self.assertEqual(added["read"], (0.73, ["start", "second", "flow"]))
        added.clear()
        wrong_flow = replace(flow, raw={**flow.raw, "Image": "/Device/HarddiskVolume3/Other/worker.exe"})
        events = [start, first, second, wrong_flow]
        correlate_windows_object_access(events, EvidenceIndex(events), {}, add)
        self.assertEqual(added, {})

    def test_interactive_launch_connection_requires_same_process_instance(self):
        from submission_agent.detection.sysmon_tree import find_windows_process_connections

        start = replace(_record("start", "process", "sysmon", 1, EventID=1,
                                Image="C:/ProgramData/tools/example.scr", ParentImage="C:/Windows/explorer.exe"),
                        process_key="workstation:launch")
        child = replace(_record("child", "process", "sysmon", 3, EventID=1,
                                Image="C:/Windows/System32/cmd.exe"),
                        process_key="workstation:child", parent_process_key=start.process_key)
        flow = replace(_record("flow", "network", "sysmon", 2, EventID=3, Initiated=True, DestinationPort=8443),
                       process_key=start.process_key, dst_ip="192.0.2.10")
        for candidate, expected in ((flow, {"start", "child", "flow"}),
                                    (replace(flow, hostname="other"), set()),
                                    (replace(flow, raw={**flow.raw, "Initiated": False}), set())):
            results = set()
            items = [start, child, candidate]
            find_windows_process_connections(items, EvidenceIndex(items),
                                             lambda event, *args, **kwargs: results.add(event.physical_id))
            self.assertEqual(results, expected)

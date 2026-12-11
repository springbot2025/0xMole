from time import monotonic
import unittest

from oxmole.detection import collect, detect
from oxmole.investigator import EvidenceReview


A = "b099183a-098b-4026-b41a-6225d0772a2e"
B = "cc9d84ca-544d-4c20-b46d-7da025899ba6"
C = "a5164dd4-2049-4021-9911-f8fbf26dc015"


def event(name, kind, action, t, obj="", actor="", host="node.red", pid=None, ppid=None):
    return name, {"_source_path": f"data/{host}/ecar.json", "hostname": host,
                  "object": kind, "action": action, "timestamp_ms": 1700000000000 + t * 1000,
                  "objectID": obj, "actorID": actor, "pid": pid, "ppid": ppid}


def reviewer(events):
    return EvidenceReview(collect(events, review_context=True), {"physical_id_set": []})


class EcarIdentityTests(unittest.TestCase):
    def test_rule_propagation_partitions_reused_pid_across_domains(self):
        start = event("malicious", "PROCESS", "CREATE", 5, A, pid=2300)
        start[1]["properties"] = {"image_path": "/bin/bash", "command_line": 'bash -c "history -c"'}
        own = event("related", "FILE", "WRITE", 6, actor=A, pid=2300)
        foreign = event("foreign", "FILE", "WRITE", 6, host="node.blue", pid=2300)
        short = event("ambiguous", "FILE", "WRITE", 6, host="node", pid=2300)
        self.assertEqual(set(detect([start, foreign, short, own])["physical_id_set"]), {"malicious", "related"})

    def test_lookup_without_pid_and_process_open_actor(self):
        review = reviewer([event("caller", "PROCESS", "CREATE", 1, A),
                           event("target", "PROCESS", "CREATE", 1, B),
                           event("access", "PROCESS", "OPEN", 500, B, A),
                           event("child", "PROCESS", "CREATE", 520, C, A)])
        self.assertEqual(review.neighbors(2), {0: "process-effect"})
        self.assertEqual(review.neighbors(3), {0: "parent-child"})
        result = review.tools.query({"tool": "neighbors", "anchor": "e3"},
                                    {"e3": 2}, deadline=monotonic() + 3)
        self.assertEqual(result, [0])

    def test_pid_reuse_full_domain_and_closed_lifetimes(self):
        review = reviewer([event("start", "PROCESS", "CREATE", 5, A, pid=55),
                           event("closed", "PROCESS", "TERMINATE", 7, A, pid=55),
                           event("old-pid", "FILE", "WRITE", 6, actor=B, pid=55),
                           event("wrong-pid", "FILE", "WRITE", 6, actor=A, pid=56),
                           event("late", "FILE", "READ", 10, actor=A, pid=55),
                           event("other", "FILE", "READ", 6, actor=A, host="node.blue", pid=55)])
        self.assertIn(0, review.neighbors(1))
        for i in range(2, 6):
            self.assertNotIn(0, review.neighbors(i))

    def test_duplicate_start_and_invalid_id_never_create_provenance(self):
        review = reviewer([event("one", "PROCESS", "CREATE", 1, A, pid=50),
                           event("two", "PROCESS", "CREATE", 2, A, pid=50),
                           event("write", "FILE", "WRITE", 3, actor=A, pid=50),
                           event("invalid", "FILE", "WRITE", 3, actor="0" * 36, pid=50)])
        self.assertFalse(review.paths.neighbors(2))
        self.assertFalse(review.paths.neighbors(3))

    def test_high_fanout_keeps_reverse_lookup_even_after_forward_cap(self):
        events = [event("start", "PROCESS", "CREATE", 0, A, pid=60)]
        events += [event(f"file-{i}", "FILE", "WRITE", i, actor=A, pid=60) for i in range(1, 90)]
        review = reviewer(events)
        self.assertLessEqual(len(review.paths.neighbors(0)), 12)
        self.assertEqual(review.paths.neighbors(89)[0], "process-effect")

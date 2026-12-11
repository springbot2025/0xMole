"""Inert Tracee JSON rows reproducing process and kernel result boundaries."""

import unittest
from copy import deepcopy
from unittest.mock import patch

from oxmole.detection import collect, predict
from oxmole.linux_tracee import TYPES


def event(kind, t, pid, ppid, name, result, *args, uid=1040):
    return {
        "_source_path": "data/kernel/events.json",
        "hostName": "station-7",
        "mountNamespace": 994,
        "processId": pid,
        "threadId": pid,
        "parentProcessId": ppid,
        "userId": uid,
        "processName": name,
        "timestamp": t,
        "eventName": kind,
        "eventId": TYPES[kind],
        "returnValue": result,
        "argsNum": len(args),
        "args": [{"name": k, "type": t, "value": v} for k, t, v in args],
    }


def launch(t, pid, ppid, name, path, argv):
    return event(
        "execve",
        t,
        pid,
        ppid,
        name,
        0,
        ("pathname", "const char*", path),
        ("argv", "const char*const*", argv),
    )


def opening(kind, t, pid, ppid, name, path, flags):
    args = [("pathname", "const char*", path), ("flags", "int", flags)]
    if kind == "security_file_open":
        args.extend([("dev", "dev_t", 18), ("inode", "unsigned long", 172)])
    else:
        args.append(("dirfd", "int", -100))
    return event(kind, t, pid, ppid, name, 0 if kind == "security_file_open" else 3, *args)


def birth(t, pid, ppid, child, name, uid=1040):
    return event(
        "clone",
        t,
        pid,
        ppid,
        name,
        child,
        ("flags", "unsigned int", "CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID"),
        uid=uid,
    )


ROOT = "/var/tmp/.diag-cache/"
FILE = "package.txz"
FIRST = ROOT + "program"
SECOND = ROOT + "lib/worker"


def episode():
    s = {
        "archive": launch(37.0, 54, 11, "sh", "/usr/bin/tar", ["tar", "xf", FILE]),
        "read-hook": opening("security_file_open", 37.1, 54, 11, "tar", ROOT + FILE, "O_RDONLY"),
        "read-fd": opening("openat", 37.10001, 54, 11, "tar", FILE, "O_RDONLY"),
        "launch-primary": launch(38.0, 66, 11, "nohup", FIRST, [FIRST]),
        "launch-child": launch(38.05, 67, 66, "program", SECOND, [SECOND]),
    }
    for i in range(4):
        addr = {"sa_family": "AF_INET", "sin_addr": f"192.0.2.{i+12}", "sin_port": 8339}
        s["contact" + str(i)] = event(
            "connect",
            38.1 + i * 0.001,
            67,
            66,
            "worker",
            -115,
            ("sockfd", "int", 3 + i),
            ("addrlen", "int", 16),
            ("addr", "struct sockaddr*", str(addr) if i % 2 else addr),
        )
    return s


def observed(source):
    rows = collect(source.items(), review_context=True)
    return {r.ident: r for r in rows}, predict(rows)


def value(row, key, v):
    next(a for a in row["args"] if a["name"] == key)["value"] = v


class TraceeTests(unittest.TestCase):
    def test_port_scoped_sliding_window_is_invariant_to_clock_translation(self):
        for offset in (0.0, .8995, .8985, .9005):
            scene = episode()
            for row in scene.values():
                row["timestamp"] += offset
            extra = deepcopy(scene["contact0"])
            extra["timestamp"] -= .001
            value(extra, "addr", {"sa_family":"AF_INET","sin_addr":"192.0.2.100","sin_port":52001})
            data = dict(sorted([*scene.items(),("other-port",extra)],key=lambda entry:entry[1]["timestamp"]))
            with self.subTest(offset=offset), patch("oxmole.linux_tracee.Contacts.MEMORY_ROWS",2):
                self.assertEqual(set(observed(data)[1]["physical_id_set"]),set(scene))

    def test_same_descriptor_reuse_preserves_alternative_valid_witness(self):
        scene=episode()
        duplicate=deepcopy(scene["contact0"])
        duplicate["timestamp"]-=.001
        value(duplicate,"sockfd",4)
        source=dict(sorted([*scene.items(),("early-duplicate",duplicate)],key=lambda entry:entry[1]["timestamp"]))
        selected=set(observed(source)[1]["physical_id_set"])
        self.assertEqual(len(selected),len(scene))
        self.assertTrue({"contact0","contact1","contact2","contact3"}<=selected)
    def test_boot_clock_and_nonblocking_outcome_through_primary_entry(self):
        s = episode()
        rows, p = observed(s)
        self.assertEqual(set(s), set(p["physical_id_set"]))
        self.assertEqual({"TA0002", "TA0005"}, set(p["ta_physical_ids"]))
        for row in rows.values():
            self.assertIsNone(row.timestamp)
        for i in range(4):
            self.assertIn("EINPROGRESS", rows[f"contact{i}"].review_note)
        s["contact0"]["returnValue"] = 0
        self.assertIn("returned zero", observed(s)[0]["contact0"].review_note)

    def test_exclusive_creation_and_exact_file_resolution(self):
        s = episode()
        for tag, p in (("first", FIRST), ("second", SECOND)):
            t = 37.6 if tag == "first" else 37.7
            flags = "O_WRONLY|O_CREAT|O_EXCL"
            s[tag + "-hook"] = opening("security_file_open", t, 54, 11, "tar", p, flags)
            s[tag + "-fd"] = opening("openat", t + 0.0001, 54, 11, "tar", p.removeprefix(ROOT), flags)
        rows, p = observed(s)
        self.assertEqual(set(episode()), set(p["physical_id_set"]))
        for tag in ("first", "second"):
            self.assertTrue(rows[tag + "-fd"].review_signals)
        for change in ("mismatch", "denied", "wrong-thread", "overwrite", "too-late"):
            with self.subTest(change=change):
                case = deepcopy(s)
                r = case["first-fd"]
                if change == "mismatch":
                    value(r, "pathname", "another-path")
                elif change == "denied":
                    r["returnValue"] = -17
                elif change == "wrong-thread":
                    r["threadId"] = 99
                elif change == "overwrite":
                    value(r, "flags", "O_WRONLY|O_CREAT")
                else:
                    r["timestamp"] = 38.01
                self.assertNotIn("first-fd", observed(case)[0])

    def test_rejects_partial_or_conflicting_evidence(self):
        for reason in (
            "mount",
            "container",
            "pid namespace",
            "host",
            "source path",
            "user",
            "wrong parent",
            "exec argument",
            "duplicate operand",
            "missing operands",
            "count mismatch",
            "failed read",
            "wrong archive",
            "same fd",
            "same address",
            "small fanout",
            "mixed ports",
            "late",
            "wrong family type",
            "same executable",
            "future kernel clock",
        ):
            with self.subTest(reason=reason):
                s = episode()
                child = s["launch-child"]
                c = s["contact3"]
                if reason == "mount":
                    child["mountNamespace"] = 62
                elif reason == "container":
                    child["containerId"] = "different"
                elif reason == "pid namespace":
                    child["pidNamespace"] = "different"
                elif reason == "host":
                    child["hostName"] = "elsewhere"
                elif reason == "source path":
                    child["_source_path"] = "data/elsewhere/events.json"
                elif reason == "user":
                    child["userId"] = 63
                elif reason == "wrong parent":
                    child["parentProcessId"] = 4
                elif reason == "exec argument":
                    value(child, "argv", ["different"])
                elif reason == "duplicate operand":
                    child["args"].append(deepcopy(child["args"][0]))
                    child["argsNum"] += 1
                elif reason == "missing operands":
                    child.pop("args")
                elif reason == "count mismatch":
                    child["argsNum"] = 1
                elif reason == "failed read":
                    s["read-fd"]["returnValue"] = -13
                elif reason == "wrong archive":
                    value(s["read-hook"], "pathname", ROOT + "other.tgz")
                elif reason == "same fd":
                    value(c, "sockfd", 3)
                elif reason == "same address":
                    value(c, "addr", s["contact0"]["args"][-1]["value"])
                elif reason == "small fanout":
                    s.pop("contact2")
                elif reason == "mixed ports":
                    value(c, "addr", {"sa_family": "AF_INET", "sin_addr": "192.0.2.15", "sin_port": 7})
                elif reason == "late":
                    c["timestamp"] += 10
                elif reason == "wrong family type":
                    value(c, "addr", {"sa_family": []})
                elif reason == "same executable":
                    value(child, "pathname", FIRST)
                    value(child, "argv", [FIRST])
                else:
                    child["timestamp"] = 1900000000
                self.assertFalse(observed(s)[1]["physical_id_set"])

    def test_process_generation_and_boot_scope(self):
        for change in (
            "exec missing args",
            "exec duplicate timestamp",
            "exit",
            "birth",
            "unknown new parent",
            "distinct boot IDs",
            "boot reset without explicit ID",
        ):
            s = episode()
            if change == "distinct boot IDs":
                for r in s.values():
                    r["bootId"] = "boot-old"
                s["launch-primary"]["bootId"] = "boot-new"
            elif change == "boot reset without explicit ID":
                order = list(s.items())
                other = event("exit", 1.0, 600, 1, "other", 0)
                other.update(eventName="unknown-syscall", eventId=99999)
                s = dict([*order[:3], ("other", other), *order[3:]])
            elif change == "exec duplicate timestamp":
                s["reuse"] = deepcopy(s["launch-child"])
            elif change == "exec missing args":
                s["reuse"] = launch(38.07, 67, 66, "worker", "/usr/bin/true", ["true"])
                s["reuse"].pop("args")
            elif change in {"birth", "unknown new parent"}:
                s["reuse"] = birth(38.07, 80, 1, 67, "sh")
                if change == "unknown new parent":
                    value(s["reuse"], "flags", "CLONE_PARENT")
            else:
                s["reuse"] = event("exit_group", 38.07, 67, 66, "worker", 0)
            with self.subTest(change=change):
                self.assertFalse(observed(s)[1]["physical_id_set"])

    def test_reading_procfs_is_not_sufficient_for_a_discovery_tactic(self):
        s = episode()
        s["cat"] = launch(35.9, 81, 80, "sh", "/usr/bin/cat", ["cat", "/proc/cpuinfo"])
        s["cpu-hook"] = opening("security_file_open", 36.0, 81, 80, "cat", "/proc/cpuinfo", "O_RDONLY")
        s["cpu-open"] = opening("openat", 36.0001, 81, 80, "cat", "/proc/cpuinfo", "O_RDONLY")
        for row in s.values():
            row["bootId"] = "one"
        rows, p = observed(s)
        self.assertTrue(rows["cat"].review_signals)
        self.assertNotIn("TA0007", p["ta_physical_ids"])
        self.assertFalse(observed({k: s[k] for k in ("cat", "cpu-hook", "cpu-open")})[0])
        # Two independently logged command branches descend from one worker created by root sshd.
        for key, row in (
            ("worker", birth(30.0, 5, 1, 9, "sshd", uid=0)),
            ("shell", birth(31.0, 9, 5, 11, "sshd")),
            ("session-tool", birth(37.5, 11, 9, 66, "sh")),
            ("shell-two", birth(34.0, 9, 5, 80, "sshd")),
            ("cat-birth", birth(35.0, 80, 9, 81, "sh")),
        ):
            s[key] = row
        # Explicit boot IDs let the importer accept a chronologically unordered stream.
        for row in s.values():
            row["bootId"] = "one"
        self.assertEqual(
            {"cat", "cpu-hook", "cpu-open"}, set(observed(s)[1]["ta_physical_ids"]["TA0007"])
        )
        reparent = deepcopy(s)
        reparent["session-tool"]["parentProcessId"] = 1
        self.assertNotIn("TA0007", observed(reparent)[1]["ta_physical_ids"])
        reparent["original-shell"] = dict(
            launch(31.2, 11, 9, "sh", "/usr/bin/sh", ["sh"]), bootId="one"
        )
        self.assertIn("TA0007", observed(reparent)[1]["ta_physical_ids"])
        for mismatch in ("separate session", "wrong UID", "incompatible clone"):
            case = deepcopy(s)
            if mismatch == "separate session":
                case["shell-two"]["processId"] = 19
                case["other-worker"] = dict(case["worker"], returnValue=19)
            elif mismatch == "wrong UID":
                case["shell-two"]["userId"] = 8050
            else:
                value(case["cat-birth"], "flags", "CLONE_PARENT")
            with self.subTest(mismatch=mismatch):
                self.assertNotIn("TA0007", observed(case)[1]["ta_physical_ids"])

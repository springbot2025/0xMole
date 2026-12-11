"""Native PROV-JSON package review with source clocks, explicit relations and ordinary controls."""

import unittest
from copy import deepcopy
from unittest.mock import patch

from oxmole.camflow_provenance import CamFlowCollector
from oxmole.detection import predict
from oxmole.investigator import EvidenceReview


def block():
    return {
        "prefix": {"prov": "http://www.w3.org/ns/prov", "cf": "http://www.camflow.org"},
        "_source_path": "data/linux/telemetry.json",
    }


def metadata(kind, serial, t):
    return {
        "prov:type": kind,
        "cf:boot_id": 9,
        "cf:epoch": 1,
        "cf:machine_id": "cf:node",
        "cf:id": str(serial),
        "cf:jiffies": str(t),
        "cf:date": "2020:07:08T04:05:06",
    }


def entity(kind, seq, t, version=0, **kw):
    return {**metadata(kind, seq, t), "cf:version": version, **{"cf:" + k: v for k, v in kw.items()}}


def relation(kind, i, t, a, b, allowed=True):
    return {
        **metadata(kind, i, t),
        "prov:usedEntity": "cf:" + a,
        "prov:generatedEntity": "cf:" + b,
        "cf:allowed": "true" if allowed else "false",
    }


def batch(i, t, words):
    b = block()
    b["entity"] = {
        f"cf:a{i+idx}": entity("argv", i + idx, t, value=w, truncated="false")
        for idx, w in enumerate(words)
    }
    return b


def build(host="198.51.100.23", tool="wget"):
    network = (
        ["wget", host + "/another-source-4.deb"]
        if tool == "wget"
        else ["curl", "--output", "another-source-4.deb", "http://" + host + "/else.deb"]
    )
    return {
        "download": batch(100, 1000, network),
        "install": batch(200, 1010, ["dpkg", "--install", "another-source-4.deb"]),
    }


def graph(stream):
    for i, (key, t, tool) in enumerate((("download", 1000, "wget"), ("install", 1010, "dpkg")), 1):
        row = block()
        nodes = row["entity"] = {}
        nodes["cf:" + key + "mem"] = entity("process_memory", i, t, mntns=1, pidns=2, netns=3)
        nodes["cf:" + key + "execfile"] = entity("file", 10 + i, t, version=1)
        nodes["cf:" + key + "old"] = entity("file", 10 + i, t, version=0)
        nodes["cf:" + key + "name"] = entity("path", 20 + i, t, pathname="/usr/bin/" + tool)
        edges = row["wasDerivedFrom"] = {}
        for n, ref in enumerate(stream[key]["entity"]):
            eid = f"cf:{key}arg{n}"
            edges[eid] = relation("arg", 1100 + i * 10 + n, t, ref[3:], key + "mem")
        edges["cf:" + key + "exe"] = relation("exec", 300 + i, t, key + "execfile", key + "mem")
        edges["cf:" + key + "version"] = relation(
            "version_entity", 400 + i, t, key + "old", key + "execfile"
        )
        edges["cf:" + key + "naming"] = relation("named", 500 + i, t, key + "name", key + "old")
        stream[key + "-relations"] = row
    return stream


def effect(stream, key, mode, t, version):
    row = block()
    eid = key + "-file"
    task = key + "-task"
    path = key + "-path"
    row["entity"] = {
        "cf:" + eid: entity("file", 1050, t, version=version),
        "cf:" + path: entity("path", 1250, t, pathname="/var/tmp/another-source-4.deb"),
    }
    row["activity"] = {"cf:" + task: entity("task", 1300 + version, t, pid=128 + version)}
    row["wasDerivedFrom"] = {"cf:" + key + "-named": relation("named", 1400 + version, t, path, eid)}
    if version:
        row["wasDerivedFrom"]["cf:file-v"] = relation("version_entity", 1500, t, "download-file", eid)
    row["used"] = {
        "cf:"
        + key
        + "-owner": {
            **metadata("memory_read", 1600 + version, t),
            "cf:allowed": "true",
            "prov:activity": "cf:" + task,
            "prov:entity": "cf:" + key + "mem",
        }
    }
    group = row["used"] if mode == "read" else row.setdefault("wasGeneratedBy", {})
    group["cf:" + key + "-effect"] = {
        **metadata(mode, 1700 + version, t),
        "cf:allowed": "true",
        "prov:activity": "cf:" + task,
        "prov:entity": "cf:" + eid,
    }
    stream[key + "-io"] = row


def inspect(source, review=True):
    c = CamFlowCollector(review)
    for i, r in source.items():
        c.feed(i, r)
    rows = []
    c.apply(rows)
    p = predict(rows)
    v = EvidenceReview(rows, p)
    shown = {rows[idx].ident for group in v.cold_groups(5) for idx in v.start(group).indices}
    return {r.ident: r for r in rows}, shown, p


class CamFlowProvenanceTests(unittest.TestCase):
    def test_sparse_declarations_join_for_review_without_execution_or_file_verdict(self):
        for tool in ("wget", "curl"):
            s = build(tool=tool)
            rows, shown, p = inspect(s)
            self.assertEqual(set(s), shown)
            self.assertFalse(p["physical_id_set"])
            self.assertTrue(
                all(
                    not r.witnesses and not r.direct_facts and r.timestamp is None
                    for r in rows.values()
                )
            )
            self.assertFalse(inspect(s, review=False)[0])
        s = build()
        s["wrapper"] = batch(300, 1009, ["sudo", "dpkg", "-i", "another-source-4.deb"])
        rows, shown, _ = inspect(s)
        self.assertEqual(set(s), shown)
        self.assertEqual(3, len(rows))
        self.assertIn("sudo argv requesting dpkg", rows["wrapper"].review_activity[0])
        self.assertNotIn("sudo", rows["install"].review_activity[0])
        self.assertIn("Child execution is unverified", rows["wrapper"].review_note)

    def test_distinct_package_format_and_downloader(self):
        source = {
            "f": batch(21, 17, ["curl", "-O", "http://203.0.113.8/field-tools.rpm"]),
            "i": batch(42, 24, ["dnf", "install", "./field-tools.rpm"]),
        }
        rows, shown, p = inspect(source)
        self.assertEqual(set(source), shown)
        self.assertEqual("dnf local installation arguments", rows["i"].review_activity[0])
        self.assertFalse(p["physical_id_set"])

    def test_normal_installation_and_ordinary_remotes(self):
        s = build("repo.example.net")
        self.assertFalse(inspect(s)[0])
        s = build("https://198.51.100.18")
        self.assertFalse(inspect(s)[0])
        s = build()
        s["download"]["entity"]["cf:a101"][
            "cf:value"
        ] = "http://user:secret@192.0.2.1/another-source-4.deb"
        self.assertFalse(inspect(s)[0])
        s = build()
        s["install"]["entity"]["cf:a202"]["cf:value"] = "other.deb"
        self.assertFalse(inspect(s)[0])
        s = build()
        s["installer2"] = batch(400, 998, ["wget", "198.51.100.2/another-source-4.deb"])
        self.assertFalse(inspect(s)[0])
        self.assertFalse(inspect({"download": build()["download"]})[0])

    def test_scope_order_gaps_and_conflicts(self):
        for field, value in (
            ("cf:boot_id", 4),
            ("cf:machine_id", "cf:other"),
            ("cf:epoch", 3),
            ("cf:jiffies", "999"),
        ):
            s = build()
            for v in s["install"]["entity"].values():
                v[field] = value
            with self.subTest(field=field):
                self.assertFalse(inspect(s)[0])
        for mutate in (
            "source",
            "missing",
            "truncated",
            "split ticks",
            "nonconsecutive",
            "conflict",
            "namespace",
        ):
            s = build()
            row = s["install"]["entity"]["cf:a202"]
            if mutate == "source":
                s["install"]["_source_path"] = "data/other/prov.json"
            elif mutate == "missing":
                del s["install"]["entity"]["cf:a201"]
            elif mutate == "truncated":
                row["cf:truncated"] = "true"
            elif mutate == "split ticks":
                row["cf:jiffies"] = "1011"
            elif mutate == "nonconsecutive":
                row["cf:id"] = "204"
            elif mutate == "namespace":
                s["install"]["prefix"]["cf"] = "https://example.invalid"
            else:
                s["conflict"] = deepcopy(s["install"])
                s["conflict"]["entity"]["cf:a202"]["cf:value"] = "different.rpm"
            with self.subTest(mutate=mutate):
                self.assertFalse(inspect(s)[0])

    def test_exact_direction_process_version_and_executable(self):
        s = graph(build())
        for name, records in (("forward", s), ("reverse", dict(reversed(s.items())))):
            rows, shown, p = inspect(records)
            self.assertIn("download-relations", shown)
            self.assertIn("matching named executable", rows["install"].review_note)
            self.assertFalse(p["physical_id_set"])
        for mutation in (
            "argument owner",
            "wrong executable",
            "forged version",
            "namespace",
            "denied argument",
            "denied exec",
            "extra argument",
        ):
            s = graph(build())
            r = s["install-relations"]
            edges = r["wasDerivedFrom"]
            if mutation == "argument owner":
                edges["cf:installarg1"]["prov:generatedEntity"] = "cf:other"
            elif mutation == "wrong executable":
                r["entity"]["cf:installname"]["cf:pathname"] = "/usr/bin/false"
            elif mutation == "forged version":
                r["entity"]["cf:installold"]["cf:id"] = "999"
            elif mutation == "namespace":
                r["entity"]["cf:installmem"]["cf:pidns"] = 8
            elif mutation == "denied argument":
                edges["cf:installarg1"]["cf:allowed"] = "false"
            elif mutation == "denied exec":
                edges["cf:installexe"]["cf:allowed"] = "false"
            else:
                edges["cf:extraneous"] = relation("arg", 5001, 1010, "extra", "installmem")
            with self.subTest(mutation=mutation):
                self.assertFalse(inspect(s)[0])

    def test_independent_argument_declarations_bound_across_records(self):
        s = graph(build())
        e = s["download"]["entity"].pop("cf:a100")
        s["argv-executable"] = {**block(), "entity": {"cf:a100": e}}
        rows, shown, p = inspect(s)
        self.assertIn("argv-executable", shown)
        self.assertIn("argv-executable", rows["download"].witnesses)
        self.assertFalse(p["physical_id_set"])

    def test_repeated_entity_identity_and_legitimate_local_mirror(self):
        for change in ("new record", "clock", "wall clock"):
            source = build()
            duplicate = deepcopy(source["install"])
            if change == "clock":
                for row in duplicate["entity"].values():
                    row["cf:jiffies"] = "900000"
            elif change == "wall clock":
                for row in duplicate["entity"].values():
                    row["cf:date"] = "2020:08:08T04:05:06"
            source["second-declaration"] = duplicate
            with self.subTest(change=change):
                self.assertFalse(inspect(source)[0])
        ordinary = build("10.33.4.7")
        rows, visible, p = inspect(ordinary)
        self.assertEqual(set(ordinary), visible)
        self.assertFalse(p["physical_id_set"])
        self.assertTrue(all(not r.direct_facts and not r.corroborated_signals for r in rows.values()))

    def test_directed_file_versions_do_not_cross_generation_or_activity(self):
        s = graph(build())
        effect(s, "download", "write", 1004, 0)
        effect(s, "install", "read", 1014, 1)
        rows, shown, _ = inspect(s)
        self.assertIn("download-io", shown)
        self.assertIn("install-io", shown)
        for mutation in (
            "unlinked version",
            "same number different inode",
            "wrong task",
            "wrong owning memory",
            "wrong direction",
            "missing task",
        ):
            q = deepcopy(s)
            r = q["install-io"]
            if mutation == "unlinked version":
                del r["wasDerivedFrom"]["cf:file-v"]
            elif mutation == "same number different inode":
                r["entity"]["cf:install-file"]["cf:id"] = "9000"
            elif mutation == "wrong task":
                r["used"]["cf:install-effect"]["prov:activity"] = "cf:neighbor"
            elif mutation == "wrong owning memory":
                r["used"]["cf:install-owner"]["prov:entity"] = "cf:othermem"
            elif mutation == "missing task":
                del r["activity"]
            else:
                r["used"]["cf:install-effect"]["prov:type"] = "write"
            with self.subTest(mutation=mutation):
                self.assertNotIn("install-io", inspect(q)[1])

    def test_prefix_aliases_and_inert_malformed_values(self):
        import json

        s = build()
        renamed = json.loads(
            json.dumps(s)
            .replace('"cf:', '"camera:')
            .replace('"prov:', '"v:')
            .replace('"cf"', '"camera"')
            .replace('"prov"', '"v"')
        )
        self.assertEqual(set(s), inspect(renamed)[1])
        for bad in ([], {}, None, True):
            r = build()
            r["download"]["entity"]["cf:a100"]["cf:date"] = bad
            self.assertFalse(inspect(r)[0])

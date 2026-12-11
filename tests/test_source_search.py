"""Physical archive retrieval through the normal, concurrent runner and defensive review loop."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from oxmole import runner
from oxmole.detection import collect
from oxmole.investigator import EvidenceReview
from oxmole.source_search import SceneSource, use_source


EMPTY = {"physical_id_set": [], "ta_physical_ids": {}}


def write_scene(scene, files):
    index = {}
    for relative, entries in files.items():
        path = scene / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(json.dumps(r) for _,r in entries), encoding="utf-8")
        for n,(ident, _) in enumerate(entries, 1):
            index[ident] = {"filepath":relative, "linenumber":n}
    (scene / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")


def fixture(scene, prefix=""):
    def entries(scope, host, ref):
        return [(prefix+scope+str(i), {"hostname":host, "timestamp":1700000000+i,
                "operation":"read", "request_id":ref, "status":"success",
                "body":"secret-sentinel-from-original-log", "token":"private-token-value"})
                for i in range(12)]
    # Mix a visually identical short hostname from another FQDN in the very same file.
    write_scene(scene, {"data/mixed/events.json":entries("a","db.a.example","Doc-15")+
                        entries("b","db.b.example","Doc-15")+entries("c","db.a.example","doc-15"),
                        "data/clone/events.json":entries("d","db.a.example","Doc-15")})


def load(scene):
    archive = SceneSource()
    with use_source(archive):
        rows = collect(runner.load_indexed_records(scene/"Label_Index.json",scene/"data"), True)
    return rows, archive


class SourceSearchTest(unittest.TestCase):
    def test_zeek_case_sensor_namespace_and_rows_already_retained_by_collect(self):
        with TemporaryDirectory() as tmp:
            scene = Path(tmp)
            common = {"ts":1700000120, "uid":"C9aX", "observer":{"name":"tap-A"}}
            write_scene(scene, {
                "data/sensor/conn.json":[("flow",dict(common, **{"id.orig_h":"192.0.2.1","id.resp_h":"192.0.2.2"}))],
                "data/sensor/http.json":[("http", dict(common,method="GET")),
                                         ("different-case", dict(common,uid="C9ax")),
                                         ("different-sensor", dict(common,observer={"name":"tap-B"}))],
                "data/other/http.json":[("different-directory", dict(common,method="GET"))],
            })
            rows, source = load(scene)
            initial = [r.ident for r in rows]
            self.assertIn("http", initial)
            review = EvidenceReview(rows, EMPTY, source=source)
            known = {"flow":initial.index("flow")}
            hits = review.tools.query({"tool":"source","field":"connection_uid","anchor":"flow"},
                                      known, deadline=monotonic()+5)
            self.assertEqual([rows[i].ident for i in hits], ["http"])
            self.assertEqual(initial, [r.ident for r in rows])
            self.assertEqual(source.records["http"].location["record"], 1)

    def test_raw_identity_and_provenance_only_on_source_lookups(self):
        with TemporaryDirectory() as tmp:
            scene=Path(tmp)
            fixture(scene)
            rows, source = load(scene)
            initial={r.ident for r in rows}
            review=EvidenceReview(rows,EMPTY,source=source)
            idx=next(i for i,r in enumerate(rows) if r.ident in {"a0","a1"})
            known={"e2":idx}
            until=monotonic()+10
            for bad in [{"field":"../../path"},{"field":[]},{"text":"Doc-15"},{"path":"a"},{"limit":9}]:
                self.assertEqual(review.tools.query({"tool":"source","anchor":"e2",**bad},known,deadline=until),[])
            self.assertEqual(review.tools.query({"tool":"source","anchor":"unknown"},known,deadline=until),[])
            self.assertEqual(review.tools.query({"tool":"source","anchor":"e2"},known,deadline=0),[])
            self.assertEqual(source.scans,0)
            ask={"tool":"source","anchor":"e2","field":"request_id","limit":8}
            new=review.tools.query(ask,known,deadline=until)
            self.assertTrue(new)
            self.assertEqual(review.tools.query(ask,known,deadline=until),new)
            self.assertEqual(source.scans,1)
            for i in new:
                ident=rows[i].ident
                self.assertTrue(ident.startswith("a"))
                self.assertNotIn(ident,initial)
                self.assertFalse(review.neighbors(i))
                loc=source.records[ident].location
                self.assertEqual(loc["record"],int(ident[1:])+1)
                self.assertEqual(source.files[int(loc["file"][1:])-1][1],"data/mixed/events.json")
            self.assertEqual(review.tools.query({**ask,"field":"record"},known,deadline=until),[idx])

    def test_runner_observer_resolves_new_ids_and_exact_match_cannot_support_a_finding(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name in ("left","right"):
                fixture(root/name, name+"-")
            seen={}
            real=runner.investigate
            class Gateway:
                enabled=True
                def scene_allowance(self,*args): return None
                def close_scene(self,allowance): pass
                def diagnostics(self): return {}
            def observed(rows, baseline, client, stop, executor, large, allowance):
                initial={r.ident for r in rows}
                scene_name=next(iter(initial)).partition("-")[0]
                frames=[]
                class Client:
                    def review(self,prompt,payload,**opts):
                        packet=json.loads(payload)
                        selftest.assertNotIn("secret-sentinel",payload)
                        selftest.assertNotIn("private-token",payload)
                        selftest.assertNotIn("Doc-15",payload)
                        selftest.assertNotIn("data/mixed/",payload)
                        by_id={e["id"]:e for e in packet["events"]}
                        ids={alias:rows[int(alias[1:])-1].ident for alias in by_id}
                        selftest.assertTrue(all(i.startswith(scene_name+"-") for i in ids.values()))
                        frames.append((packet["phase"],ids,by_id))
                        root_alias=next((a for a,i in ids.items() if i.partition("-")[2] in {"a0","a1","a10","a11"}),None)
                        if packet["phase"]=="screen" and root_alias:
                            return {"queries":[{"tool":"source","anchor":root_alias,"field":"request_id"}]}
                        return {"findings":[{"id":alias,"confidence":"high","tactic":"TA0010",
                                    "support":[root_alias]} for alias in by_id if root_alias and alias!=root_alias]}
                output,stats=real(rows,baseline,Client(),stop,executor,large,allowance)
                newly_seen={ident for phase,ids,events in frames if phase!="screen" for a,ident in ids.items()
                            if ident not in initial and "source_location" in events[a] and events[a].get("same_source_field")}
                seen[id(rows)]=(newly_seen,stats,output)
                return output,stats
            selftest=self
            with patch.object(runner.ModelClient,"from_environment",return_value=Gateway()), patch.object(runner,"investigate",observed):
                self.assertEqual(runner._run_multi_scenario(root/"answers",runner._discover_scenarios(root)),0)
            self.assertEqual(len(seen),2)
            for new,stats,out in seen.values():
                self.assertTrue(new)
                self.assertGreater(stats["source_ids_retrieved"],0)
                self.assertEqual(out,EMPTY)
            self.assertTrue((root/"answers"/"done.txt").exists())


if __name__=="__main__":
    unittest.main()

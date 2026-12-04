import sys, json
from pathlib import Path
from collections import Counter
sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario
from submission_agent.detection import analyze
from submission_agent.agent.review import attach_votes, make_seed_hook, confidence
scene=sys.argv[1]
ev=load_scenario(Path("/data")/scene)
hits=[h for h in []]
from submission_agent.adapters.zircolite import run_zircolite
hits,_=run_zircolite(ev, Path("/tmp")/scene, timeout=300)
base=analyze(ev,hits,correlate=False); attach_votes(ev,base,hits)
a=analyze(ev,hits,seed_hook=make_seed_hook(base))
gold=set(json.load(open(f"/gold/{scene}.json"))["physical_id_set"])
pred=set(a["prediction"]["physical_id_set"])
fps=[c for c in a["candidates"] if c["physical_id"] in pred-gold]
print(f"### {scene}: pred={len(pred)} fp={len(fps)}")
print("  FP source:", Counter(c["source"] for c in fps).most_common())
print("  FP score:", Counter(round(c["score"],2) for c in fps).most_common(6))
print("  FP votes:", Counter(tuple(c.get("votes",[])) for c in fps).most_common(5))
print("  FP reasons (top):")
for r,n in Counter(r for c in fps for r in c["reasons"]).most_common(8): print(f"    {n:3} {r[:90]}")
tps=[c for c in a["candidates"] if c["physical_id"] in pred&gold]
print("  TP reasons (top):")
for r,n in Counter(r for c in tps for r in c["reasons"]).most_common(5): print(f"    {n:3} {r[:90]}")
if scene.startswith("PERTURBED"):
    gl=[c for c in a["candidates"] if c["physical_id"] in gold]
    print(f"  gold in pool={len(gl)}; scores:", Counter(round(c["score"],2) for c in gl).most_common())
    print("  gold not in pool:", sum(1 for g in gold if g not in {c['physical_id'] for c in a['candidates']}))

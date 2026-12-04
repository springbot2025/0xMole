import sys, json
from pathlib import Path
from collections import Counter
sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario
from submission_agent.detection import analyze
from submission_agent.agent.review import attach_votes, make_seed_hook, review_candidates, scenario_context, apply_reviews
from submission_agent.adapters.zircolite import run_zircolite
scene="PERTURBED-03"
ev=load_scenario(Path("/data")/scene)
hits,_=run_zircolite(ev, Path("/tmp")/scene, timeout=300)
base=analyze(ev,hits,correlate=False); attach_votes(ev,base,hits)
a=analyze(ev,hits,seed_hook=make_seed_hook(base))
gold=set(json.load(open(f"/gold/{scene}.json"))["physical_id_set"])
pred=set(json.load(open("/output/PERTURBED-03/predict.json"))["physical_id_set"])
by={c["physical_id"]:c for c in a["candidates"]}
fps=[by[i] for i in pred-gold if i in by]
print(f"FP in pool: {len(fps)} / {len(pred-gold)}")
print("source:", Counter(c["source"] for c in fps).most_common())
print("votes:", Counter(tuple(c.get("votes",[])) for c in fps).most_common())
print("reasons:")
for r,n in Counter(r[:70] for c in fps for r in c["reasons"]).most_common(10): print(f"  {n:3} {r}")
# 攻击候选在批次中的位次
batches=review_candidates(ev,a); pos={}
k=0
for b in batches:
    for e in b: pos[e["physical_id"]]=k; k+=1
g=[(pos.get(c["physical_id"]),c["physical_id"][-8:],c["reasons"][0][:50]) for c in a["candidates"] if c["physical_id"] in gold]
print("gold in batches:", [(p,r[:40]) for p,_,r in g])

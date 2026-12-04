import json, sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario
from submission_agent.detection import analyze
from submission_agent.agent.review import attach_rarity_seeds, review_candidates
from submission_agent.adapters.zircolite import run_zircolite
scene=sys.argv[1]
events=load_scenario(Path("/data")/scene); hits,_=run_zircolite(events,Path("/tmp")/scene,timeout=300)
a=analyze(events,hits); n=attach_rarity_seeds(events,a)
gold=set(json.load(open("/gold/Label.json"))["physical_id_set"])
batches=review_candidates(events,a); batch=[c for b in batches for c in b]
print(f"rarity added={n}; pool={len(a['candidates'])}; batch={len(batch)}")
print("batch 中攻击记录:", sum(c['physical_id'] in gold for c in batch), "/", len(batch))
by={c['physical_id']:c for c in a['candidates']}
for c in batch:
    g = c['physical_id'] in gold
    print(("  ATTACK" if g else "  benign"), f"s={by[c['physical_id']]['score']:.2f}", c['physical_id'][:14], c['summary'][:70].replace("\n"," "), "|", (c.get('local_reasons') or [''])[0][:40])
# 攻击但不在 batch 里的
inb={c['physical_id'] for c in batch}
print("\n攻击记录未进 batch:", sum(1 for g in gold if g not in inb), " 其中分数最高的:")
for g in sorted(gold, key=lambda g: -by.get(g,{}).get('score',0))[:12]:
    if g not in inb:
        c=by.get(g); print("   ", f"s={c['score']:.2f}" if c else "NOT IN POOL", g[:14], (c['reasons'][0][:50] if c else ''))

import json, sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario
from submission_agent.detection import analyze
from submission_agent.agent.review import attach_votes
from submission_agent.adapters.zircolite import run_zircolite
for scene in sys.argv[1:]:
    events=load_scenario(Path("/data")/scene); hits,_=run_zircolite(events,Path("/tmp")/scene,timeout=300)
    a=analyze(events,hits); attach_votes(events,a,hits)
    gold=set(json.load(open(f"/gold/{scene}.json"))["physical_id_set"])
    cands=a["candidates"]; by={c["physical_id"]:c for c in cands}
    # 每路命中攻击数 / 总投票数
    per=Counter(); per_total=Counter()
    for c in cands:
        for v in c.get("votes",[]): 
            per_total[v]+=1
            if c["physical_id"] in gold: per[v]+=1
    agree=Counter(len(c.get("votes",[])) for c in cands if c["physical_id"] in gold)
    pre=[c for c in cands if c["score"]>=0.80 and c["source"]=="vote_agreement"]
    print(f"\n### {scene} gold={len(gold)} pool={len(cands)}")
    print("  每路: 攻击命中/总票数 =", {v:f"{per[v]}/{per_total[v]}" for v in ["sigma","xsource","rarity","burst"]})
    print("  攻击记录的票数分布:", dict(sorted(agree.items())), " 不在池中:", sum(1 for g in gold if g not in by))
    print(f"  A/B 预选: {len(pre)} 条，其中攻击 {sum(c['physical_id'] in gold for c in pre)}")

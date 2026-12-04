import sys, json
from pathlib import Path
from collections import Counter
sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario
from submission_agent.agent.digest import _basename, _image, _cmd, _parent
for scene in sys.argv[1:]:
    ev=load_scenario(Path("/data")/scene)
    gold=set(json.load(open(f"/gold/{scene}.json"))["physical_id_set"])
    procs=[e for e in ev if e.event_type=="process" and _basename(_image(e))]
    rel=Counter((e.hostname.lower(), _parent(e), _basename(_image(e))) for e in procs)
    cand=[e for e in procs if rel[(e.hostname.lower(), _parent(e), _basename(_image(e)))]<=3]
    tp=[e for e in cand if e.physical_id in gold]
    print(f"\n### {scene}: 候选={len(cand)} 攻击={len(tp)}/攻击进程={sum(1 for e in procs if e.physical_id in gold)}")
    c=Counter((_parent(e),_basename(_image(e))) for e in cand)
    print("  Top:", c.most_common(8))
    print("  攻击:", sorted({(_parent(e),_basename(_image(e))) for e in tp}))

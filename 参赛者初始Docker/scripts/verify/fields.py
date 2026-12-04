import sys, json
from collections import Counter
from pathlib import Path
sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario
ev=load_scenario(Path("/data/PERTURBED-03"))
print("events:",len(ev))
print("event_type:",Counter(e.event_type for e in ev).most_common())
print("source:",Counter(e.raw.get("SourceType") for e in ev).most_common())
for et in ["process","process_exit","network","auth","file","module","registry","other"]:
    ex=[e for e in ev if e.event_type==et][:1]
    for e in ex: print(f"\n[{et}] keys:", sorted(e.raw.keys())[:25]); print("   sample:", json.dumps(e.raw,ensure_ascii=False)[:300])

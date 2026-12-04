import sys, json
from pathlib import Path
from collections import Counter
sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario
from submission_agent.agent.digest import _basename, _image, _parent, _cmd, _user
for scene in sys.argv[1:]:
    ev=load_scenario(Path("/data")/scene)
    gold=json.load(open(f"/gold/{scene}.json"))["physical_id_set"]
    print(f"\n### {scene}")
    for e in ev:
        if e.physical_id in gold:
            if e.event_type=="process":
                print(f"  PROC  {_basename(_image(e)) or _image(e)[-40:]:28} parent={_basename(_parent(e)):18} user={_user(e)[:18]:18} | {_cmd(e)[:70]}")
            else:
                print(f"  {e.event_type:14} {e.raw.get('object','')}:{e.raw.get('action','')} src={e.raw.get('SourceType')}")
    # 保留行的名字分布
    names=Counter(_basename(_image(e)) for e in ev if e.event_type=="process" and _basename(_image(e)))
    print("  top kept names:", names.most_common(12))

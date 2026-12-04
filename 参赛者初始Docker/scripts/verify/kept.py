import sys, json
from pathlib import Path
from collections import Counter
sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario
from submission_agent.agent.digest import _interesting, _basename, _image, _cmd
for scene in sys.argv[1:]:
    ev=load_scenario(Path("/data")/scene)
    c=Counter(_basename(_image(e)) for e in ev if e.event_type=="process" and _interesting(e))
    print(f"\n### {scene} total={sum(c.values())}")
    for n,k in c.most_common(14): print(f"  {k:5} {n}")
    # 攻击进程 cmd.exe 的命令行
    gold=json.load(open(f"/gold/{scene}.json"))["physical_id_set"]
    for e in ev:
        if e.physical_id in gold and e.event_type=="process":
            print("  GOLD", _basename(_image(e)), "|", _cmd(e)[:120])

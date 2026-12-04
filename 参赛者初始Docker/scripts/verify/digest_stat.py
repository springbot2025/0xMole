import sys, json
from pathlib import Path
sys.path.insert(0, "C:/Users/Admin/Desktop/0xMole/参赛者初始Docker")
from submission_agent.data_pipeline import load_scenario
from submission_agent.agent.digest import digest
for scene in sys.argv[1:]:
    ev=load_scenario(Path("C:/Users/Admin/AppData/Local/Temp/verify/alldata")/scene)
    text,st=digest(ev); gold=json.load(open(f"C:/Users/Admin/AppData/Local/Temp/verify/gold/{scene}.json"))["physical_id_set"]
    gl={e.physical_id[-12:] for e in ev if e.physical_id in gold}
    hit=[l for l in text.split("\n") if l[:12] in gl]
    print(f"{scene}: lines={st['kept']} chars={st['chars']} (~{st['chars']//3} tok) gold_lines={len(hit)}")

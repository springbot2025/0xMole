import sys, json
from pathlib import Path
from collections import Counter, defaultdict
sys.path.insert(0, "C:/Users/Admin/Desktop/0xMole/参赛者初始Docker")
from submission_agent.data_pipeline import load_scenario
from submission_agent.agent.digest import _basename, _image, _cmd, _user
for scene in sys.argv[1:]:
    ev=load_scenario(Path("/data")/scene)
    gold=set(json.load(open(f"/gold/{scene}.json"))["physical_id_set"])
    procs=[e for e in ev if e.event_type=="process" and _basename(_image(e))]
    cnt=Counter((_basename(_image(e))) for e in procs)
    sysdir=("/usr/bin/","/usr/sbin/","/bin/","/sbin/","c:/windows/","/usr/lib/","/opt/microsoft/","/usr/local/bin/")
    # 候选：名字出现次数 <= 5 且不在系统目录
    cand=[e for e in procs if cnt[_basename(_image(e))]<=5 and not _image(e).startswith(sysdir) and not _basename(_image(e)) in ("sh","bash","cmd.exe","powershell.exe")]
    tp=[e for e in cand if e.physical_id in gold]
    print(f"\n### {scene}: 候选={len(cand)} 其中攻击={len(tp)} / 攻击进程总数={sum(1 for e in procs if e.physical_id in gold)}")
    names=Counter(_basename(_image(e)) for e in cand)
    print("  候选名 Top:", names.most_common(10))
    print("  攻击命中:", sorted({_basename(_image(e)) for e in tp}))

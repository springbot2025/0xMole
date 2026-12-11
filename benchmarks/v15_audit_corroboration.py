"""Corroborate publisher time-window proxies using independent named artifacts and audit transactions."""
from collections import defaultdict
import ipaddress
import json
from pathlib import Path
import re
import sys

from v15_linux_holdout import AUDIT, NODE, TITLE, read, sha, utc_minute, write

PROTOCOL = "f480106037933c0c2c366f30b53b9c93201701887f1394fa686ddf525822c72d"


def decoded(rows):
    argv = []
    for row in rows:
        if not re.search(r'type=(?:EXECVE|PROCTITLE)\b', row):
            continue
        for arg in TITLE.findall(row):
            try:
                argv.append(bytes.fromhex(arg).decode("utf8").replace("\0", " "))
            except (ValueError, UnicodeDecodeError):
                continue
        argv.extend(re.findall(r'(?:^|\s)a\d+="([^"]*)"', row))
        argv.extend(re.findall(r'(?:^|\s)proctitle="([^"]*)"', row))
    return " ".join(argv)


def field(row, key):
    m = re.search(r'(?:^|\s)' + key + r'=(?:"([^"]*)"|([^\s]+))', row)
    return (m[1] if m[1] is not None else m[2]) if m else ""


def word(text, needle):
    return re.search(r"(?<![\w.-])" + re.escape(needle) + r"(?![\w.-])", text) is not None


def mutation(rows):
    syscalls = [r for r in rows if "type=SYSCALL " in r and field(r,"success") == "yes"]
    if not syscalls:
        return False
    if any("type=PATH " in r and field(r,"nametype") in ("CREATE","DELETE") for r in rows):
        return True
    for r in syscalls:
        if field(r,"arch") == "c000003e":
            n = field(r,"syscall")
            f = field(r, "a1" if n == "2" else "a2")
            if n in ("2","257") and re.fullmatch(r"[0-9a-fA-F]+", f) and (int(f,16) & 3) in (1,2):
                return True
    return False


def relevant(case, label, rows):
    rows = [s.partition("\x1d")[0] for s in rows]
    args = decoded(rows)
    text = " ".join(rows) + " " + args
    if case["family"] == "exfiltration":
        names = set(label.get("full file paths", [])) | set(label["exfiltrated data"])
        return any(word(text, name) for name in names if name)
    if case["family"] == "lm":
        ips = {v for v in label["external host"] if re.fullmatch(r"[\d.]+",v)}
        peers = {field(r,"addr") for r in rows}
        for row in rows:
            s = field(row,"saddr")
            if s.startswith("0200") and re.fullmatch(r"[0-9A-Fa-f]{16,}",s):
                peers.add(str(ipaddress.IPv4Address(bytes.fromhex(s[8:16]))))
        return bool(ips & peers) and re.search(r"(?<!\w)ssh(?:d)?(?!\w)", text) is not None
    mechanisms = set(label["mechanism_name"])
    paths = {field(r,"name") for r in rows if "type=PATH " in r}
    if mechanisms & {"Account Manipulation","Create Account"}:
        if any(re.search(r"\btype=(?:ADD_USER|DEL_USER|CHGRP_ID|GRP_MGMT|USER_MGMT)\b", r) for r in rows):
            return True
        if any(word(args, exe) for exe in ("usermod","useradd","adduser","chpasswd","passwd","gpasswd")):
            return True
        if paths & {"/etc/passwd","/etc/group","/etc/shadow","/etc/gshadow"} and mutation(rows):
            return True
    if mechanisms & {"Modify Authentication Process","External Remote Services"}:
        return mutation(rows) and any(p.startswith(("/etc/pam.d/","/etc/ssh/")) for p in paths)
    if mechanisms & {"Boot or Logon Initialization Scripts","Boot or Logon Autostart Execution"}:
        return mutation(rows) and any(p == "/etc/rc.local" or p.startswith(("/etc/init.d/","/etc/profile.d/","/etc/systemd/","/etc/xdg/autostart/")) or p.endswith(("/.bashrc","/.profile")) for p in paths)
    if "Scheduled Task/Job" in mechanisms:
        return ((word(args,"crontab") and not re.search(r"\s-l\b", args) and len(args.strip().split())>1) or
                (mutation(rows) and any(p.startswith(("/etc/cron","/var/spool/cron")) for p in paths)))
    return False


def anchor(root):
    plan = read(root/"preregistered.json"); fixture=root/"fixture-lines"
    if sha((root/"corroboration-preregistered.json").read_bytes()) != PROTOCOL:
        raise ValueError("Protocol changed")
    manifest = read(fixture/"manifest.json"); labels={}
    for pin in plan["lab_truth"].values():
        for line in (root/"raw"/pin).read_bytes().splitlines():labels.update(json.loads(line))
    anchors = {}
    for case in plan["cases"]:
        if case["source"] != "lab":continue
        scene=case["case"]; idir=fixture/"blind"/scene; ids=read(idir/"Label_Index.json")
        originals=next((idir/"data").rglob("audit.log"))
        with originals.open(encoding="utf-8-sig") as inp: lines=inp.readlines()
        by_group=defaultdict(list)
        for ident,row in ids.items():
            text=lines[row["linenumber"]-1]
            if m:=AUDIT.search(text):
                h=NODE.search(text); by_group[(h[1] if h else "",*m.groups())].append((ident,text))
        target=set(); offset=manifest["cases"][scene]["offset_minutes"]
        time_ids=set(read(fixture/"truth"/(scene+".json"))["positive_ids"])
        matched_events=0
        for (_,ts,_),records in by_group.items():
            minute=int(float(ts)//60) + offset if offset is not None else None
            if not any(minute in {utc_minute(t[:16],"%Y-%m-%d %H:%M") for t in step["timestamp"]} and
                       relevant(case,step,[r for _,r in records]) for step in labels[case["label"]]):continue
            target.update(ident for ident,_ in records if ident in time_ids)
            matched_events+=1
        anchors[scene]={"ids":sorted(target),"events":matched_events,"expected":case["tactic"]}
    write(root/"corroborated-anchors.json",anchors)
    print("scenes",len(anchors),"with corroboration",sum(bool(r["ids"]) for r in anchors.values()),
          "manifest",sha((root/"corroborated-anchors.json").read_bytes()))


def compare(root, versions):
    if sha((root/"corroborated-anchors.json").read_bytes())!="9dca3b653939182324a6e73d262ab153da7e4d34af7fc586f7c8bb11f1d7c5af":
        raise ValueError("Corroborated source anchors changed")
    anchors=read(root/"corroborated-anchors.json");result={}
    for tag in versions:
        cases={}
        routing=read(root/(tag+"-routing.json"))
        for scene,truth in anchors.items():
            ids=set(truth["ids"]); out=read(root/tag/scene/"predict.json")
            tac=out["ta_physical_ids"].get(truth["expected"], [])
            admissible={src for frame in routing["scenes"][scene]["frames"] for src,_ in frame["links"]}
            cases[scene]={"eligible":len(ids),"physical":len(ids.intersection(out["physical_id_set"])),
                          "tactic":len(ids.intersection([tac] if isinstance(tac,str) else tac)),
                          "candidate":len(ids&admissible)}
        result[tag]={"cases":cases,"step_counts":{k:sum(bool(r[k]) for r in cases.values()) for k in ["eligible","physical","tactic","candidate"]}}
    write(root/"corroborated-comparison.json",result)
    print({k:v["step_counts"] for k,v in result.items()})


if __name__=="__main__":
    p=Path(sys.argv[1])
    if len(sys.argv)>2:compare(p,sys.argv[2:])
    else:anchor(p)

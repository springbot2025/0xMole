"""Prepare and score independently pinned native audit recordings from two publishers."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
from urllib.request import urlopen
from tempfile import TemporaryDirectory

PLAN = "6883eb7a6b31a6301b9dac7bade5d1aa99731d39fd0a346583a0267b669519bd"
MANIFEST = "68b2ff4e4c7294fccb9409d18ef3aed1d4f326171e4717e7f39246eeb240e16d"
AUDIT = re.compile(r"\bmsg=audit\((\d+(?:\.\d+)?):(\d+)\)")
WALL = re.compile(r"(\d{4}-\d\d-\d\dT\d\d-\d\d)")
NODE = re.compile(r"(?:^|\s)node=([^\s]+)")
TITLE = re.compile(r"(?:^|\s)(?:proctitle|a\d+)=([a-fA-F0-9]{2,8192})(?=\s|$)")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\r\n")


def checked_source(root, plan, source, name, blob):
    repo, rev = plan["sources"][source]
    base = f"{repo}/{rev}/{name}"
    with urlopen("https://raw.githubusercontent.com/" + base, timeout=30) as response:
        pointer = response.read()
    if hashlib.sha1(b"blob " + str(len(pointer)).encode() + b"\0" + pointer).hexdigest() != blob:
        raise ValueError(f"Git blob changed: {name}")
    content = pointer
    if pointer.startswith(b"version https://git-lfs.github.com/spec/v1"):
        checksum = re.search(rb"oid sha256:([a-f0-9]{64})", pointer)[1].decode()
        size = int(re.search(rb"size (\d+)", pointer)[1])
        if size > 50_000_000:
            raise ValueError("Unexpected LFS object size")
        cache = root/"raw"/blob
        if cache.exists() and sha(cache.read_bytes()) == checksum:
            content = cache.read_bytes()
        else:
            with urlopen("https://media.githubusercontent.com/media/" + base + "?raw=true", timeout=30) as response:
                content = response.read(size + 1)
        if len(content) != size or sha(content) != checksum:
            raise ValueError(f"LFS payload changed: {name}")
    (root/"raw").mkdir(exist_ok=True)
    (root/"raw"/blob).write_bytes(content)
    return content


def utc_minute(text, fmt):
    return int(datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).timestamp() // 60)


def align_clock(name, stamps):
    low, high = [utc_minute(t, "%Y-%m-%dT%H-%M") for t in WALL.findall(name)]
    minutes = Counter(int(float(ts) // 60) for ts in stamps)
    valid = [offset for offset in range(-14*60, 14*60+1, 15)
             if minutes and sum(n for t,n in minutes.items() if low <= t + offset <= high) >= .9 * sum(minutes.values())]
    return valid[0] if len(valid) == 1 else None


def describes(text, family):
    decoded = []
    for hex_text in TITLE.findall(text):
        try:
            decoded.append(bytes.fromhex(hex_text).decode("utf-8").replace("\0", " "))
        except (ValueError, UnicodeDecodeError):
            continue
    text = (text + " " + " ".join(decoded)).casefold()
    def has(expression):
        return re.search(expression, text) is not None
    if family == "credential-store":
        return has(r"/etc/(?:g?shadow)(?![a-z0-9_./-])")
    if family == "user-discovery":
        return has(r'(?<![\w.-])whoami(?=$|[\s"/])')
    if family == "schedule":
        return has(r"/(?:etc/cron(?:\.|tab)|var/spool/cron/)") or (has(r"\bcrontab\b") and has(r'(?<!\w)-e(?=[\s"]|$)'))
    if family == "at-schedule":
        return has(r'(?:/(?:s?bin)/at|(?:^|\bcomm=|\ba0=)["]at)(?=[\s"]|$)')
    if family == "key-search":
        return has(r"\bfind\b") and has(r"\.ssh\b|\bid_(?:rsa|ed25519)\b")
    if family == "firewall":
        return ((has(r"\bufw\b") and has(r"\bdisable\b")) or (has(r"\biptables\b") and has(r'--flush\b|[\s"]-f[\s"]'))
                or (has(r"\bsystemctl\b") and has(r"\bstop\b") and has(r"\bfirewalld\b"))
                or (has(r"\bfirewall-cmd\b") and has(r"--panic-on\b")))
    raise ValueError(family)


def prepare(root):
    if sha((root/"preregistered.json").read_bytes()) != PLAN:
        raise ValueError("Preregistered study design changed")
    plan = read(root/"preregistered.json")
    labels = {}
    for name, blob in plan["lab_truth"].items():
        for line in checked_source(root, plan, "lab", name, blob).splitlines():
            labels.update(json.loads(line))
    destination = root/"fixture-lines"
    if destination.exists():
        raise FileExistsError(destination)
    with TemporaryDirectory(dir=root) as staging:
        fixture = Path(staging)/"fixture"
        fixture.mkdir()
        rel = "data/endpoint/audit.log"
        summary = {}
        for case in plan["cases"]:
            scene = case["case"]
            raw = checked_source(root, plan, case["source"], case["path"], case["blob"])
            lines = [line.removesuffix("\n") for line in io.StringIO(raw.decode("utf-8-sig"), newline=None)]
            events, stamps, positions = defaultdict(list), [], {}
            index = {}
            for n, row in enumerate(lines,1):
                ident = "pr-" + sha(f'{case["blob"]}:{n}'.encode())[:24]
                index[ident] = {"filepath":rel,"linenumber":n}
                if match := AUDIT.search(row):
                    node = NODE.search(row)
                    key = ((node[1] if node else ""), *match.groups())
                    events[key].append((ident, row))
                    stamps.append(match[1])
                    positions[ident] = int(float(match[1]) // 60)
            offset, mins = None, []
            if case["source"] == "lab":
                offset = align_clock(case["path"], stamps)
                times = {s[:16] for step in labels[case["label"]] for s in step["timestamp"]}
                mins = [utc_minute(t, "%Y-%m-%d %H:%M") for t in times]
                matching = {ident for ident,m in positions.items() if offset is not None and m+offset in mins}
            else:
                matching = {ident for entries in events.values() if describes(" ".join(x[1] for x in entries),case["family"])
                            for ident,_ in entries}
            sub = fixture/"blind"/scene
            (sub/rel).parent.mkdir(parents=True)
            (sub/rel).write_bytes(raw)
            write(sub/"Label_Index.json",index)
            write(fixture/"truth"/(scene+".json"),{"positive_ids":sorted(matching),"negative_ids":[]})
            summary[scene] = {"source":case["source"],"label":case["label"],"expected_tactic":case["tactic"],
                              "rows":len(lines),"matched":len(matching),"raw_sha256":sha(raw),"offset_minutes":offset,
                              "matched_events":sum(any(ident in matching for ident,_ in xs) for xs in events.values())}
        pins = {p.relative_to(fixture).as_posix():sha(p.read_bytes()) for p in sorted(fixture.rglob("*")) if p.is_file()}
        write(fixture/"manifest.json",{"protocol_sha256":PLAN,"cases":summary,"pins":pins,"sources":plan["sources"]})
        if sha((fixture/"manifest.json").read_bytes()) != MANIFEST:
            raise ValueError("Physical input/label manifest differs from its frozen version")
        fixture.rename(destination)
        print("Prepared",len(summary),"sealed cases")


def evaluate(root, versions, output):
    fixture = root/"fixture-lines"
    if sha((fixture/"manifest.json").read_bytes()) != MANIFEST:
        raise ValueError("Physical fixture manifest changed")
    manifest=read(fixture/"manifest.json")
    for name,pin in manifest["pins"].items():
        if sha((fixture/name).read_bytes()) != pin: raise ValueError(name)
    report={"protocol":PLAN,"fixture":sha((fixture/"manifest.json").read_bytes()),"versions":{}}
    for tag in versions:
        folder=root/tag; transported=read(folder/"report.json"); packets=read(root/(tag+"-routing.json"))
        if packets["digest"] != transported["digest"] or packets["manifest_sha256"] != report["fixture"] or transported["live"]:
            raise ValueError("Runner/probe image or fixture mismatch")
        results={}
        for case,meta in manifest["cases"].items():
            anchors=set(read(fixture/"truth"/(case+".json"))["positive_ids"])
            predicted=read(folder/case/"predict.json"); rs=packets["scenes"][case]
            tactic=predicted["ta_physical_ids"].get(meta["expected_tactic"],[])
            tactic_ids=set([tactic] if isinstance(tactic,str) else tactic)
            picks=set(predicted["physical_id_set"])
            results[case]={**meta,"selected":len(picks),"any_selection":bool(picks),"correct_scene_tactic":bool(tactic_ids),
                           "physical_proxy":len(picks & anchors),"tactic_proxy":len(tactic_ids & anchors),
                           "candidate_proxy":rs["citable_positive_claim_ids"],"candidate_frames":rs["frame_count"]}
        panels={}
        for source in ("lab","splunk"):
            rows=[r for r in results.values() if r["source"]==source]
            panels[source]={"total":len(rows),"scorable":sum(bool(r["matched"]) for r in rows),
                            **{k:sum(bool(r[k]) for r in rows) for k in ("any_selection","correct_scene_tactic","physical_proxy","tactic_proxy","candidate_proxy","candidate_frames")},
                            "rows":sum(r["rows"] for r in rows),"matching_original_lines":sum(r["matched"] for r in rows),
                            "matching_events":sum(r["matched_events"] for r in rows)}
        report["versions"][tag]={"image":transported["digest"],"cases":results,"panels":panels}
    write(output,report)
    print(json.dumps({k:r["panels"] for k,r in report["versions"].items()},indent=2))


def evaluate_controls(root, versions, output):
    fixture = root / "control-fixture"
    manifest_hash = sha((fixture / "manifest.json").read_bytes())
    if manifest_hash != "bb22305fbe1a498512f6825a1fceb99aef7bfcfe4f2e9e4634baf7e591550f53":
        raise ValueError("Control fixture changed")
    manifest = read(fixture / "manifest.json")
    for filename, checksum in manifest["pins"].items():
        if sha((fixture / filename).read_bytes()) != checksum:
            raise ValueError(filename)

    study = {"manifest": manifest_hash, "versions": {}}
    for version in versions:
        run = read(root / version / "report.json")
        probe = read(root / (version + "-routing.json"))
        if run["live"] or run["digest"] != probe["digest"] or probe["manifest_sha256"] != manifest_hash:
            raise ValueError("Control replay and routing provenance differ")
        scenes = {}
        for name, source in manifest["cases"].items():
            truth = read(fixture / "truth" / (name + ".json"))
            known = set(truth["negative_ids"])
            predicted = read(root / version / name / "predict.json")
            selected = set(predicted["physical_id_set"])
            if len(known) != source["rows"] or truth["positive_ids"] or selected - known:
                raise ValueError("Control row truth or predictions are invalid")
            packet = probe["scenes"][name]
            scenes[name] = {"rows": len(known), "false_positives": len(selected),
                            "candidate_ids": packet["citable_negative_claim_ids"], "frames": packet["frame_count"]}
        study["versions"][version] = {"image": run["digest"], "scenes": scenes,
                                     "total": {k: sum(v[k] for v in scenes.values()) for k in next(iter(scenes.values()))}}
    write(output, study)
    print({tag: data["total"] for tag, data in study["versions"].items()})


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path);parser.add_argument("--compare",nargs=2)
    parser.add_argument("--controls", nargs=2)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if args.controls:evaluate_controls(args.root, args.controls, args.output)
    elif args.compare:evaluate(args.root,args.compare,args.output)
    else:prepare(args.root)

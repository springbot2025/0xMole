"""Build and compare the final preregistered Linux audit confirmation set."""
import argparse
from collections import Counter, defaultdict
from datetime import timedelta
import json
from pathlib import Path, PurePosixPath
import re
import zlib

from benchmarks.ait_holdout import event_day
from benchmarks.v151_linux_holdout import AUDIT, NODE, attributes, audit_string, original_lines, read, sha, write

REGISTRATION = "1b9b6b90ccd1d63adddaeb8c8bbc082b67401ae09ef0b6833cab1911826ecca5"


def captures_operation(rows, family):
    for line in rows:
        e = attributes(line, True)
        name = audit_string(e.get("name", ""))
        if e.get("type") == "PATH":
            if family == "profile" and e.get("nametype") in ("CREATE", "DELETE") and (
                name in ("/etc/profile", "/etc/bash.bashrc") or name.startswith("/etc/profile.d/") or
                re.fullmatch(r"/(?:root|home/[^/]+)/(?:\.bashrc|\.profile)", name)
            ):
                return True
            if family == "hidden" and e.get("nametype") == "CREATE" and PurePosixPath(name).name.startswith(".") and PurePosixPath(name).name not in (".", ".."):
                return True
        if e.get("type") == "PROCTITLE":
            argv = audit_string(e.get("proctitle", "")).rstrip("\0").split("\0")
        elif e.get("type") == "EXECVE" and e.get("argc", "").isdigit() and 0 < int(e["argc"]) < 128:
            argv = [audit_string(e.get(f"a{i}", "")) for i in range(int(e["argc"]))]
        else:
            continue
        tool, args = PurePosixPath(argv[0]).name, argv[1:]
        if family == "hidden" and tool == "touch" and any(PurePosixPath(arg).name.startswith(".") and
                PurePosixPath(arg).name not in (".", "..") for arg in args):
            return True
        if family == "service-start" and (tool == "systemctl" and len(args) >= 2 and args[0] == "start" or
                                        tool == "service" and len(args) == 2 and args[1] == "start"):
            return True
    return False


def prepare(root):
    protocol = root / "preregistered.json"
    if sha(protocol.read_bytes()) != REGISTRATION:
        raise ValueError("Registration changed")
    p = read(protocol)
    dest = root / "fixture"
    dest.mkdir(exist_ok=False)
    meta = {}
    def emit(scene, lines, source, positive, negative, tactic, group, target, published=None):
        folder = dest / "blind" / scene
        path = "data/endpoint/audit.log"
        (folder / path).parent.mkdir(parents=True)
        index, yes, no, mapped = {}, [], [], []
        with (folder / path).open("w", encoding="utf-8", newline="\n") as output:
            for pos, (n, line) in enumerate(lines, 1):
                ident = "pr-" + sha(f"{source}:{n}".encode())[:24]
                index[ident] = {"filepath": path, "linenumber": pos}
                if n in positive:
                    yes.append(ident)
                if n in negative:
                    no.append(ident)
                if n in target:
                    mapped.append(ident)
                output.write(line + "\n")
        write(folder / "Label_Index.json", index)
        write(dest / "truth" / (scene + ".json"), {"positive_ids": yes, "negative_ids": no})
        meta[scene] = {"source": group, "rows": len(index), "positive": len(yes), "negative": len(no),
                       "tactic": tactic, "tactic_ids": mapped, "publisher_labels": published or {}}

    for i, (host, hd) in enumerate(p["hosts"].items(), 1):
        raw = (root / "raw" / host / "gather/audit.log").read_bytes()
        label_file = (root / "raw" / host / "labels/audit.log").read_bytes()
        if zlib.crc32(raw) != hd["gather_crc"] or zlib.crc32(label_file) != hd["labels_crc"]:
            raise ValueError("ZIP member mismatch")
        labels = {row["line"]: row["labels"] for row in map(json.loads, original_lines(label_file))}
        lines = list(enumerate(original_lines(raw), 1))
        days = {n: event_day("audit/audit.log", row.encode()) for n, row in lines}
        if not labels or not set(labels) <= set(days):
            raise ValueError("Physical source number is not valid")
        control_day = min(days.values()) + timedelta(days=1)
        eligible = control_day < min(days[n] for n in labels) and control_day < max(days.values())
        controls = {n for n, day in days.items() if eligible and day == control_day}
        if controls & labels.keys():
            raise ValueError("Invalid control")
        types = Counter(name for names in labels.values() for name in names)
        emit(f"end-{i:02}", [(n, s) for n, s in lines if n not in controls], host, labels, set(), "TA0004",
             "AIT", {n for n, names in labels.items() if "escalate" in names}, dict(types))
        if controls:
            emit(f"neg-{i:02}", [(n, s) for n, s in lines if n in controls], host, {}, controls, "", "control", {})

    pins = read(root / "splunk-pin.json")
    for j, (member, tactic, rule) in enumerate(p["records"], 3):
        blob = pins["datasets/attack_techniques/" + member]
        rows = list(enumerate(original_lines((root / "raw" / blob).read_bytes()), 1))
        groups = defaultdict(list)
        for n, line in rows:
            if match := AUDIT.search(line):
                node = NODE.search(line)
                groups[(node[1] if node else "", *match.groups())].append((n, line))
        yes = {n for records in groups.values() if captures_operation([s for _, s in records], rule) for n, _ in records}
        emit(f"end-{j:02}", rows, blob, yes, set(), tactic, "splunk", yes)
    pins = {f.relative_to(dest).as_posix(): sha(f.read_bytes()) for f in dest.rglob("*") if f.is_file()}
    write(dest / "manifest.json", {"cases": meta, "pins": pins, "registration_sha256": REGISTRATION})
    print("fixture", sha((dest / "manifest.json").read_bytes()))


def compare(root, tags):
    f = root / "fixture"
    checksum = sha((f / "manifest.json").read_bytes())
    if checksum != "779c7abd1bdd74b43bae84e9aec831e4091f028a85f5c8f9d0131b99e23ce105":
        raise ValueError("Frozen input changed")
    manifest = read(f / "manifest.json")
    for filename, digest in manifest["pins"].items():
        if sha((f / filename).read_bytes()) != digest:
            raise ValueError(filename)
    report = {"fixture_sha256": checksum, "versions": {}}
    for tag in tags:
        run = read(root / tag / "report.json")
        routing = read(root / (tag + "-routing.json"))
        if routing["digest"] != run["digest"] or routing["manifest_sha256"] != checksum or run["live"]:
            raise ValueError("Unpaired baseline")
        entries = {}
        for name, info in manifest["cases"].items():
            fields = read(f / "truth" / (name + ".json"))
            pos, neg = set(fields["positive_ids"]), set(fields["negative_ids"])
            prediction = read(root / tag / name / "predict.json")
            picks = set(prediction["physical_id_set"])
            tactic = prediction["ta_physical_ids"].get(info["tactic"], [])
            tactic = set([tactic] if isinstance(tactic, str) else tactic)
            scene = routing["scenes"][name]
            frames = scene["frames"]
            visible = {ident for frame in frames for ident in frame["ids"]}
            claims = {x for frame in frames for x, _ in frame["links"]}
            entries[name] = {
                "source": info["source"], "rows": info["rows"], "positive": len(pos), "negative": len(neg),
                "tactic_eligible": len(info["tactic_ids"]), "selected": len(picks), "physical_tp": len(picks & pos),
                "tactic_tp": len(tactic.intersection(info["tactic_ids"])), "fp": len(picks & neg),
                "unlabelled_picks": len(picks - pos - neg), "visible_positive": len(visible & pos),
                "citable_positive": len(claims & pos), "citable_negative": len(claims & neg),
                "packets": len(frames), "citable_any": len(claims), "review_reasons": scene["review_reasons"],
                "collected": scene["collected"]}
        report["versions"][tag] = {"image": run["digest"], "cases": entries}
    report["provider_preflight"] = read(root/"transport-preflight.json")
    write(root / "comparison.json", report)
    for tag, run in report["versions"].items():
        print(tag, [(n, d["positive"], d["negative"], d["physical_tp"], d["citable_positive"], d["fp"], d["packets"])
                    for n, d in run["cases"].items()])


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("root", type=Path)
    p.add_argument("--compare", nargs=2)
    args = p.parse_args()
    if args.compare:
        compare(args.root, args.compare)
    else:
        prepare(args.root)

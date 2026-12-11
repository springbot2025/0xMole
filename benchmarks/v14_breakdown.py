"""Score two immutable releases using preregistered primary and secondary fixtures."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
from statistics import mean


PINS = {
    "primary": "d1f96ce282a2eb950dc3435381a55abfb06f3b602d3c3fa73f4bd4e4b92170f7",
    "native": "1198da5264f58a345b9ab7049af6ebe2fbb0ea565f64fed61e6f194053248441",
}
TACTIC_PROXY = {"C&C": "TA0011", "C&C-Torii": "TA0011", "C&C-FileDownload": "TA0011",
                "DDoS": "TA0040", "dnsteal-received": "TA0010", "webshell_cmd": "TA0002"}


def read(path):
    return json.loads(path.read_text("utf-8"))


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def ratio(n, d):
    return round(n / d, 8) if d else None


def physical(pos, neg, guesses):
    tp, fp = len(pos & guesses), len(neg & guesses)
    return {"tp": tp, "fp": fp, "fn": len(pos) - tp, "tn": len(neg) - fp,
            "recall": ratio(tp, len(pos)), "fpr": ratio(fp, len(neg)), "precision": ratio(tp, tp + fp)}


def count_scene(panel, corpus, releases, native):
    name = corpus["target"]
    truth = read(panel / "truth" / (name + ".json"))
    index = read(panel / "blind" / name / "Label_Index.json")
    pos, neg = set(truth["positive_ids"]), set(truth["negative_ids"])
    if pos & neg or pos | neg != set(index):
        raise ValueError(f"Incomplete labels for {name}")
    outputs = {k: read(d / name / "predict.json") for k, d in releases.items()}
    guesses = {k: set(pred["physical_id_set"]) for k, pred in outputs.items()}
    if any(ids - set(index) for ids in guesses.values()):
        raise ValueError("Unknown output ID")
    scopes = defaultdict(set)
    for ident, origin in index.items():
        scopes[origin["filepath"]].add(ident)
    scene = {"source": corpus["original"], "positive": len(pos), "negative": len(neg),
             "physical": {k: physical(pos, neg, ids) for k, ids in guesses.items()},
             "changes": {"recovered": len((guesses["after"] - guesses["before"]) & pos),
                         "new_misses": len((guesses["before"] - guesses["after"]) & pos),
                         "new_fp": len((guesses["after"] - guesses["before"]) & neg),
                         "removed_fp": len((guesses["before"] - guesses["after"]) & neg)}}
    scene["behaviors"] = {}
    tactic_members = defaultdict(set)
    for label, known in truth["publisher_behaviors"].items():
        members = set(known)
        if not members or members - pos:
            raise ValueError("Invalid behavior annotation")
        scene["behaviors"][label] = {"eligible": len(members), **{k: len(ids & members) for k, ids in guesses.items()}}
        if label in TACTIC_PROXY:
            tactic_members[TACTIC_PROXY[label]].update(members)
    scene["tactic_proxy"] = {}
    for tactic, members in tactic_members.items():
        hits = {}
        for k, output in outputs.items():
            ids = output["ta_physical_ids"].get(tactic, [])
            hits[k] = len(members.intersection([ids] if isinstance(ids, str) else ids))
        scene["tactic_proxy"][tactic] = {"eligible_physical": len(members), **hits}
    scene["streams"] = {path: {k: physical(pos & members, neg & members, ids) for k, ids in guesses.items()}
                        for path, members in scopes.items()}
    if native:
        path = "data/inet-firewall/dnsmasq.log"
        ordinal_to_id = {index[x]["linenumber"]: x for x in scopes[path]}
        by_type = read(panel / "truth" / (name + ".roles"))
        scene["dns_types"] = {}
        for kind, ordinals in by_type.items():
            members = {ordinal_to_id[n] for n in ordinals}
            scene["dns_types"][kind] = {k: physical(pos & members, neg & members, ids) for k, ids in guesses.items()}
    return scene


def summary(scenes, version):
    counts = {m: sum(s["physical"][version][m] for s in scenes) for m in ("tp", "fp", "fn", "tn")}
    steps = [b for s in scenes for b in s["behaviors"].values()]
    tactics = [t for s in scenes for t in s["tactic_proxy"].values()]
    recalls = [s["physical"][version]["recall"] for s in scenes if s["positive"]]
    return {**counts, "micro_recall": ratio(counts["tp"], counts["tp"] + counts["fn"]),
            "fpr": ratio(counts["fp"], counts["fp"] + counts["tn"]),
            "positive_scenes": len(recalls), "detected_scenes": sum(r > 0 for r in recalls),
            "negative_only_scenes": sum(not s["positive"] for s in scenes),
            "false_alerting_negative_only_scenes": sum(not s["positive"] and s["physical"][version]["fp"] > 0
                                                        for s in scenes),
            "scene_macro_recall": round(mean(recalls), 8) if recalls else None,
            "behaviors": len(steps), "detected_behaviors": sum(b[version] > 0 for b in steps),
            "tactic_proxy_eligible": len(tactics), "tactic_proxy_hits": sum(t[version] > 0 for t in tactics),
            "behavior_macro_recall": round(mean(b[version] / b["eligible"] for b in steps), 8) if steps else None}


def compare(mode, root, before, after):
    manifest = root / "manifest.json"
    if digest(manifest) != PINS[mode]:
        raise ValueError("Manifest differs from the preregistered hash")
    spec = read(manifest)
    for name, pin in spec["fixture_sha256"].items():
        if digest(root / name) != pin:
            raise ValueError(f"Changed frozen file: {name}")
    releases = {"before": before, "after": after}
    out = {"manifest_sha256": PINS[mode], "releases": {}, "panels": {},
           "tactic_proxy_mapping": TACTIC_PROXY,
           "tactic_proxy_definition": "Secondary analyst-mapped, high-specificity label subset; "
                                     "requires a correct source-annotated physical ID under the predicted tactic."}
    for k, folder in releases.items():
        run = read(folder / "report.json")
        if run["live"] or (folder / "done.txt").read_bytes():
            raise ValueError("Expected complete offline release")
        out["releases"][k] = {key: run[key] for key in ("image", "digest", "live", "seconds")}
    for panel, corpora in spec["panels"].items():
        path = root if mode == "native" else root / panel
        cases = {c["target"]: count_scene(path, c, releases, mode == "native") for c in corpora}
        out["panels"][panel] = {"summary": {k: summary(list(cases.values()), k) for k in releases}, "scenes": cases}
    all_cases = [case for panel in out["panels"].values() for case in panel["scenes"].values()]
    out["combined"] = {k: summary(all_cases, k) for k in releases}
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=PINS)
    for arg in ("root", "before", "after", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    result = compare(args.mode, args.root, args.before, args.after)
    args.output.write_text(json.dumps(result, indent=2) + "\n", "utf-8")
    print(json.dumps({p: v["summary"] for p, v in result["panels"].items()}, indent=2))

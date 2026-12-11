"""Construct and compare the prospectively selected Linux confirmation panel."""
import argparse
from collections import defaultdict
from datetime import date, timedelta
import io
import json
from pathlib import Path
import re

from benchmarks.ait_holdout import event_day
from benchmarks.v15_linux_holdout import AUDIT, NODE, read, sha, write

PROTOCOL = "ce1cd4f6882519dd2cbbc66703a024427c1b2a1b5e8f4784b0d8e15450b69bfc"
FIELDS = re.compile(r'(?:^|\s)(\w+)=(?:"([^"]*)"|([^\s]+))')


def attributes(row, parse_nested=False):
    if parse_nested:
        row = row.replace(" msg='", " ")
    return {k: (q if q else b) for k, q, b in FIELDS.findall(row.partition("\x1d")[0])}


def audit_string(value):
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", value):
        try:
            return bytes.fromhex(value).decode("utf-8")
        except UnicodeError:
            return ""
    return value


def operation(rows, family, parse_nested=False):
    events = [attributes(row, parse_nested) for row in rows]
    vectors = []
    for e in events:
        if e.get("type") == "EXECVE" and e.get("argc", "").isdigit() and 0 < int(e["argc"]) < 128:
            argv = [audit_string(e.get(f"a{i}", "")) for i in range(int(e["argc"]))]
            if all(argv):
                vectors.append(argv)
        if e.get("type") == "PROCTITLE":
            vectors.append(audit_string(e.get("proctitle", "")).rstrip("\0").split("\0"))
        if family == "doas" and e.get("type") == "USER_CMD" and e.get("res") == "success" and e.get("cmd"):
            vectors.append(audit_string(e["cmd"]).split())
    for argv in vectors:
        tool = argv[0].rsplit("/", 1)[-1]
        args = argv[1:]
        if family == "account" and tool in ("useradd", "adduser") and any(a and not a.startswith("-") for a in args):
            return True
        if family == "kernel" and tool == "insmod" and any(re.search(r"\.ko(?:\.(?:xz|zst|gz))?$", a) for a in args):
            return True
        if family == "modules" and tool == "lsmod":
            return True
        if family == "doas" and tool == "doas" and any(a and not a.startswith("-") for a in args):
            return True
        if family == "service" and (tool == "systemctl" and len(args) >= 2 and args[0] == "stop" or
                                    tool == "service" and len(args) >= 2 and args[-1] == "stop"):
            return True
        if family == "shred" and tool == "shred" and any(a and not a.startswith("-") for a in args):
            return True
        if family == "net" and (tool == "ip" and any(a in ("addr", "route", "link", "neigh") for a in args)
                                or tool in ("ifconfig", "route", "netstat") and all(a.startswith("-") for a in args)):
            return True
    if family == "account":
        return any(e.get("type") == "ADD_USER" and e.get("res", "").rstrip("'") == "success"
                   and e.get("acct", "") not in ("", "?", "(unknown)") for e in events)
    if family == "service":
        return any(e.get("type") == "SERVICE_STOP" and e.get("res", "").rstrip("'") == "success"
                   and e.get("unit", "") not in ("", "?") for e in events)
    calls = [e for e in events if e.get("type") == "SYSCALL" and e.get("success") == "yes"
             and e.get("arch") == "c000003e"]
    if family == "modules":
        return any(e.get("syscall") in ("59", "322") and e.get("exe", "").rsplit("/", 1)[-1] == "lsmod"
                   for e in calls)
    if family == "ssh-config":
        paths = [e for e in events if e.get("type") == "PATH" and
                 (e.get("name", "") == "/etc/ssh/sshd_config" or e.get("name", "").endswith("/authorized_keys"))]
        for call in calls:
            n = call.get("syscall")
            flags = call.get("a1" if n == "2" else "a2", "")
            if paths and (n in ("82", "264", "316", "85") or n in ("2", "257") and
                          re.fullmatch(r"[a-fA-F0-9]+", flags) and (int(flags, 16) & 3) in (1, 2)):
                return True
    return False


def original_lines(raw):
    return [row.removesuffix("\n") for row in io.StringIO(raw.decode("utf-8-sig"), newline=None)]


def prepare(root):
    protocol = root / "protocol.json"
    if sha(protocol.read_bytes()) != PROTOCOL:
        raise ValueError("Protocol changed")
    p = read(protocol)
    fixture = root / "fixture-final"
    fixture.mkdir(exist_ok=False)
    details = {}
    ids = defaultdict(dict)
    truth = defaultdict(lambda: {"positive_ids": [], "negative_ids": []})
    tactic_labels = defaultdict(list)
    def put(scene, path, raw, line_numbers, source):
        lines = original_lines(raw)
        rows = []
        for n in line_numbers:
            ident = "pr-" + sha(f"{source}:{n}".encode())[:24]
            if ident in ids[scene]:
                raise ValueError("ID collision")
            ids[scene][ident] = {"filepath": path, "linenumber": len(rows) + 1}
            rows.append((ident, lines[n - 1]))
        target = fixture / "blind" / scene / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if len(rows) == len(lines):
            target.write_bytes(raw)
        else:
            target.write_bytes(("\n".join(v for _, v in rows) + "\n").encode())
        return rows

    previous = read(root.parent / "v15-holdout" / "fixture-lines" / "manifest.json")["cases"]
    old = {case["raw_sha256"] for case in previous.values()}
    for case in p["cases"]:
        scene = case["scene"]
        raw = (root / "raw" / case["blob"]).read_bytes()
        if sha(raw) in old:
            raise ValueError(f"Previous or duplicate input: {scene}")
        old.add(sha(raw))
        rows = put(scene, "data/endpoint/audit.log", raw, range(1, len(original_lines(raw)) + 1), case["blob"])
        groups = defaultdict(list)
        for ident, line in rows:
            if match := AUDIT.search(line):
                node = NODE.search(line)
                groups[(node[1] if node else "", *match.groups())].append((ident, line))
        for grouped in groups.values():
            if operation([v for _, v in grouped], case["family"]):
                truth[scene]["positive_ids"].extend(i for i, _ in grouped)
        tactic_labels[scene] = truth[scene]["positive_ids"].copy()
        details[scene] = {"tactic": case["tactic"], "rows": len(rows), "anchors": len(tactic_labels[scene]),
                          "source": "splunk", "raw_sha256": sha(raw)}

    streams = {}
    source_pins = read(root / "shaw-pins.json")
    for path, expected in source_pins.items():
        if sha((root / path).read_bytes()) != expected:
            raise ValueError(path)
    for name in ("audit/audit.log", "auth.log"):
        raw = (root / "raw/shaw/gather" / name).read_bytes()
        labels = {}
        label_file = root / "raw/shaw/labels" / name
        if not label_file.exists() and (name != "auth.log" or sha((root/"pre-outcome-stream-gap.txt").read_bytes()) !=
                                        "d577443339cf342c6140563886f5360fb9b710352c627a07fa987cbcfba5c0ef"):
            raise ValueError("Unregistered missing annotations")
        for record in original_lines(label_file.read_bytes() if label_file.exists() else b""):
            obj = json.loads(record)
            if obj["line"] in labels or not obj["labels"]:
                raise ValueError("Ambiguous physical label")
            labels[obj["line"]] = obj["labels"]
        days = [event_day(name, line.encode()) for line in original_lines(raw)]
        if any(n <= 0 or n > len(days) for n in labels):
            raise ValueError("Out-of-bounds physical truth")
        streams[name] = (raw, labels, days)
    day = max(min(days) for _, _, days in streams.values()) + timedelta(days=1)
    first_label = min(days[n - 1] for _, labels, days in streams.values() for n in labels)
    if day < first_label - timedelta(days=1):
        raise ValueError("Re-evaluate protocol discrepancy")
    scene = "new-09"
    details[scene] = {"source": "AIT", "streams": {}, "tactic": "TA0004"}
    for name, (raw, labels, days) in streams.items():
        numbers = range(1, len(days) + 1)
        filename = "data/endpoint/" + name.split("/")[-1]
        rows = put(scene, filename, raw, numbers, "shaw/" + name)
        for (ident, _), n in zip(rows, numbers, strict=True):
            if n in labels:
                truth[scene]["positive_ids"].append(ident)
                if "escalate" in labels[n]:
                    tactic_labels[scene].append(ident)
        details[scene]["streams"][filename] = {"rows": len(rows), "labels_available": name != "auth.log",
                                              "labels": len(labels)}
    control_path = root / "additional-control.json"
    if sha(control_path.read_bytes()) != "d5061f7fa769dd9ba09df4a5375a98b28e8dcbc0dfe144b812c0b85fa6014fef":
        raise ValueError("Different control registration")
    extra = read(control_path)
    date0 = date.fromisoformat(extra["day_utc"])
    raw = (root / "raw/control/gather/audit.log").read_bytes()
    days = [event_day("audit/audit.log", line.encode()) for line in original_lines(raw)]
    author = [json.loads(line)["line"] for line in original_lines((root/"raw/control/labels/audit.log").read_bytes())]
    numbers = [n for n, day in enumerate(days, 1) if day == date0]
    if not numbers or not min(days) < date0 < max(days) or date0 >= min(days[n - 1] for n in author):
        raise ValueError("Additional control invalid")
    for ident, line in put("new-11", "data/endpoint/audit.log", raw, numbers, "shaw-additional/audit.log"):
        truth["new-11"]["negative_ids"].append(ident)
    details["new-11"] = {"source": "AIT-additional-control", "date": str(date0), "rows": len(numbers)}
    for scene in ids:
        write(fixture / "blind" / scene / "Label_Index.json", ids[scene])
        write(fixture / "truth" / (scene + ".json"), truth[scene])
    write(fixture / "tactic-anchors.json", tactic_labels)
    pins = {p.relative_to(fixture).as_posix(): sha(p.read_bytes()) for p in fixture.rglob("*") if p.is_file()}
    write(fixture / "manifest.json", {"cases": details, "pins": pins, "protocol": PROTOCOL,
                                      "unscorable_primary_control": "Unlabeled auth file postdates first audit label",
                                      "additional_control": sha(control_path.read_bytes())})
    print("fixture", sha((fixture / "manifest.json").read_bytes()))


def compare(root, versions):
    fixture = root / "fixture-final"
    manifest = read(fixture / "manifest.json")
    seal = sha((fixture / "manifest.json").read_bytes())
    if seal != "e3a654fbc06c36eaf3c1523e07a04019ea3d8f8796cc0398fdb56eff38ad99b2":
        raise ValueError("Holdout changed")
    for path, pin in manifest["pins"].items():
        if sha((fixture / path).read_bytes()) != pin:
            raise ValueError(path)
    tactic_truth = read(fixture / "tactic-anchors.json")
    corrected, changed = {}, {}
    for case in read(root / "protocol.json")["cases"]:
        name = case["scene"]
        folder = fixture / "blind" / name
        text = original_lines((folder / "data/endpoint/audit.log").read_bytes())
        groups = defaultdict(list)
        for ident, row in read(folder / "Label_Index.json").items():
            line = text[row["linenumber"] - 1]
            if match := AUDIT.search(line):
                node = NODE.search(line)
                groups[(node[1] if node else "", *match.groups())].append((ident, line))
        corrected[name] = {i for rows in groups.values() if operation([v for _, v in rows], case["family"], True)
                           for i, _ in rows}
        original = set(read(fixture / "truth" / (name + ".json"))["positive_ids"])
        if original != corrected[name]:
            changed[name] = {"original": sorted(original), "corrected": sorted(corrected[name])}
    result = {"fixture_sha256": seal, "versions": {}, "annotation_erratum": {
        "reason": "After unblinding, extend field extraction to the first key inside msg='...'. "
                  "Original SERVICE_STOP criterion, recordings and package outputs are unchanged.",
        "changed": changed}}
    for version in versions:
        folder = root / version
        packaged = read(folder / "report.json")
        probe = read(root / (version + "-routing.json"))
        if packaged["digest"] != probe["digest"] or probe["manifest_sha256"] != seal or packaged["live"]:
            raise ValueError("Inconsistent runner or fixture")
        evaluated = {}
        for name, meta in manifest["cases"].items():
            truth = read(fixture / "truth" / (name + ".json"))
            positive, negative = set(truth["positive_ids"]), set(truth["negative_ids"])
            positive = corrected.get(name, positive)
            prediction = read(folder / name / "predict.json")
            selected = set(prediction["physical_id_set"])
            identities = read(fixture / "blind" / name / "Label_Index.json")
            if not selected <= set(identities):
                raise ValueError("Invalid submitted ID")
            targets = corrected.get(name, set(tactic_truth.get(name, [])))
            tactic = prediction["ta_physical_ids"].get(meta.get("tactic", ""), [])
            tactic = set([tactic] if isinstance(tactic, str) else tactic)
            frames = probe["scenes"][name]["frames"]
            citable = {claim for frame in frames for claim, _ in frame["links"]}
            row = {"source": meta["source"], "indexed": len(identities), "positives": len(positive),
                   "negatives": len(negative), "correct_tactic_anchors": len(targets), "selected": len(selected),
                   "strict_physical": len(selected & positive), "correct_tactic_selected": bool(tactic),
                   "strict_tactic": len(targets & tactic), "false_positives": len(negative & selected),
                   "unlabelled_picks": len(selected - positive - negative), "frames": len(frames),
                   "strict_candidates": len(citable & positive), "negative_candidates": len(citable & negative)}
            row["citable_any"] = len(citable)
            evaluated[name] = row
        splunk = [v for v in evaluated.values() if v["source"] == "splunk"]
        rollup = {k: sum(bool(row[k]) for row in splunk) for k in
                  ("positives", "strict_physical", "correct_tactic_selected", "strict_tactic", "strict_candidates", "frames")}
        result["versions"][version] = {"image": packaged["digest"], "cases": evaluated, "splunk_scenes": rollup}
        print(version, rollup, evaluated["new-09"], evaluated["new-11"])
    write(root / "comparison.json", result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--compare", nargs=2)
    args = parser.parse_args()
    if args.compare:
        compare(args.root, args.compare)
    else:
        prepare(args.root)

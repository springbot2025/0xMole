"""Read-only post-evaluation attribution for the CTU false positives."""

from argparse import ArgumentParser
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from statistics import median

from .otrf import source_file
from .v14_breakdown import read


SOURCE = "https://www.stratosphereips.org/datasets-iot23"
SHEET = "https://docs.google.com/spreadsheets/d/1HRqgKJp0XoSUIfW3rCQKoD_LnSCJ1k-k61PndJXWq_o/edit#gid=759627685"


def properties(rows):
    peers = defaultdict(list)
    fields = ("id.orig_h", "id.resp_p", "proto", "conn_state", "history",
              "orig_pkts", "resp_pkts", "service", "orig_bytes", "resp_bytes")
    counts = {k: Counter() for k in fields}
    for row in rows:
        peers[row["id.resp_h"]].append(float(row["ts"]))
        for k, v in counts.items():
            v[row.get(k, "unreported")] += 1
    timestamps = sorted(float(r["ts"]) for r in rows)
    periodic = []
    for times in peers.values():
        if len(times) < 4:
            continue
        times.sort()
        gaps = [b - a for a, b in zip(times, times[1:])]
        typical = median(gaps)
        if typical >= 1 and all(abs(gap - typical) <= typical * .2 for gap in gaps):
            periodic.append(len(times))
    return {
        "rows": len(rows), "field_counts": {k: dict(v.most_common()) for k, v in counts.items()},
        "distinct_peers": len(peers), "max_rows_per_peer": max(map(len, peers.values())),
        "peers_with_2plus": sum(len(t) >= 2 for t in peers.values()),
        "peers_with_3plus": sum(len(t) >= 3 for t in peers.values()),
        "peers_with_4plus": sum(len(t) >= 4 for t in peers.values()),
        "periodicity_diagnostic": "At least four visits to one peer, median interarrival >=1s, "
                                  "with every interarrival within 20% of the median; post hoc.",
        "matching_periodic_peers": len(periodic), "rows_in_matching_periodic_peers": sum(periodic),
        "unique_minutes_utc": len({int(ts // 60) for ts in timestamps}),
        "first_utc": datetime.fromtimestamp(timestamps[0], timezone.utc).isoformat(),
        "last_utc": datetime.fromtimestamp(timestamps[-1], timezone.utc).isoformat(),
    }


def run(root):
    comparison = read(root / "comparison.json")
    cases = comparison["panels"]["ctu"]["scenes"]
    errors = {n: s["changes"]["new_fp"] for n, s in cases.items()}
    if [n for n, count in errors.items() if count] != ["net-01"]:
        raise ValueError("Expected the archived CTU post-evaluation")
    name = "net-01"
    base = root / "ctu" / "blind" / name
    lookup = {loc["linenumber"]: i for i, loc in read(base / "Label_Index.json").items()}
    labels = read(root / "ctu" / "truth" / (name + ".json"))
    neg = set(labels["negative_ids"])
    new = set(read(root / "sealed-v14" / name / "predict.json")["physical_id_set"])
    old = set(read(root / "sealed-v131" / name / "predict.json")["physical_id_set"])
    added = new - old
    chosen = {"new_false_positive": [], "new_true_positive": []}
    by_state = defaultdict(Counter)
    with (base / "data/sensor/conn.json").open(encoding="utf-8") as source:
        for n, line in enumerate(source, 1):
            record = json.loads(line)
            ident = lookup[n]
            if ident in added:
                chosen["new_false_positive" if ident in neg else "new_true_positive"].append(record)
            if record.get("id.orig_h") == "192.168.2.5" and record.get("id.resp_p") == "22":
                by_state[record["conn_state"]]["negative" if ident in neg else "positive"] += 1
    data = {k: properties(v) for k, v in chosen.items()}
    fp, tp = chosen.values()
    if len(fp) != errors[name]:
        raise ValueError("False-positive lineage disagrees with main report")
    true_times = sorted(float(r["ts"]) for r in tp)
    distances = []
    for r in fp:
        ts = float(r["ts"])
        idx = bisect_left(true_times, ts)
        distances.append(min(abs(ts - t) for t in true_times[max(0, idx - 1):idx + 1]))
    data["cross_cohort"] = {
        "fp_within_one_second_of_selected_true_scan": sum(d <= 1 for d in distances),
        "fp_within_ten_seconds_of_selected_true_scan": sum(d <= 10 for d in distances),
        "fp_median_seconds_to_selected_true_scan": median(distances),
        "fp_max_seconds_to_selected_true_scan": max(distances),
        "destination_overlap": len({r["id.resp_h"] for r in fp} & {r["id.resp_h"] for r in tp}),
        "known_label_counts_by_state_for_same_source_tcp22": dict(by_state)}
    rules = root / "ctu/raw/publisher-label-rules-3-1.csv"
    source_file(rules, SHEET.replace("edit#gid=", "export?format=csv&gid="),
                "188295c15cf8dba5ccbbc57a269f6db58bdef69ee9b3691a966ed839cc656891")
    data.update(primary_totals=comparison["combined"], source_label_method=SOURCE, original_rule_sheet=SHEET,
                local_rule_sheet_sha256=hashlib.sha256(rules.read_bytes()).hexdigest(),
                by_scene_new_fp=errors, posthoc=True,
                inference="Every added benign-labeled flow was TCP/22 REJ with a reset and zero payload. "
                          "Every selected positive flow had no response (S0). The publisher labels TCP/22 "
                          "S0 as horizontal scan and TCP/22 SF as Attack; REJ is outside these rules. "
                          "This explains the label boundary. No successful application session is recorded "
                          "for these false positives and the initiating process/intent is unavailable.")
    return data


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path)
    args = cli.parse_args()
    result = run(args.root)
    (args.root / "false-positives.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print({k: {p: v[p] for p in ("distinct_peers", "peers_with_2plus", "peers_with_3plus",
                                  "first_utc", "last_utc")} for k, v in result.items() if k.startswith("new_")})
    print(result["cross_cohort"])

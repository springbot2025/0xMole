"""Convert four public OTRF captures using native event anchors, then audit the component."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

from .otrf import DATA_REV, render_event, source_file, source_group, utc_timestamp
from oxmole.event import normalize
from oxmole.windows_remote_service import remote_service_fact, refine_remote_services


CASES = {
    "covenant_sharpsc_create_dcerpc_smb_svcctl": (
        "77487bbd1fc7954adbc9ba07bfeeeb9d57192b0f0e0f54e1ee5a05c71a5be84a",
        {91131: (4624, "TA0008"), 91134: (5145, "TA0008"), 91138: (4697, "TA0008")}),
    "covenant_sharpsc_query_dcerpc_smb_svcctl": (
        "0d39ef84ead00e1d5e3bea173d00fcf7af1268ab64b6b82981301353878e665b", {}),
    "empire_psexec_dcerpc_tcp_svcctl": (
        "8f40e7fc86bbbf31ebd50b3ba537cf0f4378392ae3e74de84bee00aeb0de1fa5",
        {717708: (4624, "TA0008"), 717712: (4697, "TA0008"), 1075: (7045, "TA0008"),
         2974514: (1, "TA0002"), 717719: (4688, "TA0002")}),
    "empire_smbexec_dcerpc_smb_svcctl": (
        "c0fc435c9ce0ecdc7cd57b4055977b949ac6b1cae9d7f4ce7aa0f0e5eae7d7f1",
        {644943: (4624, "TA0008"), 644946: (5145, "TA0008"), 644952: (4697, "TA0008"),
         1007: (7045, "TA0008"), 2710439: (1, "TA0002"), 644959: (4688, "TA0002")}),
}


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, separators=(",", ":")) + "\n", "utf-8")


def prepare(root):
    report = {}
    (root / "raw").mkdir(exist_ok=True, parents=True)
    for n, (stem, (digest, anchors)) in enumerate(CASES.items(), 1):
        url = (f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{DATA_REV}/"
               f"datasets/atomic/windows/lateral_movement/host/{stem}.zip")
        archive = source_file(root / "raw" / (stem + ".zip"), url, digest)
        case = "otrf-services-" + str(n)
        blind = root / "panel" / "blind" / case
        index, annotated, files, candidate_rows = {}, {}, {}, []
        counts = Counter()
        with ExitStack() as stack:
            zipped = stack.enter_context(ZipFile(archive))
            data = stack.enter_context(zipped.open(zipped.namelist()[0]))
            for line_number, line in enumerate(data, 1):
                native = json.loads(line)
                host = native["Hostname"].lower()
                if not all(c.isalnum() or c in ".-" for c in host):
                    raise ValueError("Unexpected hostname")
                channel = source_group(native["Channel"].lower())
                path = f"data/{host}/windows_event_{channel}.xml"
                if path not in files:
                    dst = blind / path
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    files[path] = stack.enter_context(dst.open("w", encoding="utf8", newline="\n"))
                stamp = utc_timestamp(native, channel)
                xml = render_event(native, stamp)
                # Collector message fields may be multiline. One physical input occupies one line.
                xml = xml.replace("\r", "&#13;").replace("\n", "&#10;")
                files[path].write(xml + "\n")
                counts[path] += 1
                physical = "pr-" + hashlib.sha256(f"{case}/{line_number}".encode()).hexdigest()[:24]
                index[physical] = {"filepath": path, "linenumber": counts[path]}
                record_id = native["RecordNumber"]
                if (host == "workstation6.theshire.local" and record_id in anchors and
                        native["EventID"] == anchors[record_id][0]):
                    if record_id in annotated:
                        raise ValueError("Duplicate native anchor")
                    annotated[record_id] = {"physical_id": physical, "ta": anchors[record_id][1]}
                record = {"_source_path": path, "raw_text": xml}
                event = normalize(record)
                fact = remote_service_fact(event, record)
                if fact:
                    observation = SimpleNamespace(timestamp=event.timestamp, corroborated_signals=[],
                                                  physical=physical)
                    candidate_rows.append((observation, fact))
        if set(anchors) != set(annotated):
            raise ValueError("Could not map archived OTRF anchors")
        dump(blind / "Label_Index.json", index)
        dump(root / "panel" / "truth" / (case + ".json"), {
            "positive_ids": [v["physical_id"] for v in annotated.values()], "negative_ids": [],
            "anchors": annotated, "source": stem, "source_url": url, "archive_sha256": digest,
            "method": "Native record ID, FQDN, event class and operator scenario. Physical IDs outside "
                      "these analyst-adjudicated anchors are unjudged. Query is a scenario control "
                      "for remote installation attribution, not a fully benign scene."})
        refine_remote_services(candidate_rows)
        detected = {o.physical: {ta for ta, _, _ in o.corroborated_signals}
                    for o, _ in candidate_rows if o.corroborated_signals}
        report[case] = {"source": stem, "total_native_records": len(index), "anchors": len(anchors),
                        "correct_ta_anchored": sum(v["ta"] in detected.get(v["physical_id"], ())
                                                   for v in annotated.values()),
                        "selected": len(detected)}
    dump(root / "component.json", report)
    return report


def score_releases(root, folders):
    report = {}
    for ordinal in range(1, len(CASES) + 1):
        name = f"otrf-services-{ordinal}"
        truth = json.loads((root / "panel" / "truth" / (name + ".json")).read_text("utf8"))
        anchors = truth["anchors"].values()
        data = {"source": truth["source"], "anchors": len(anchors)}
        for folder in folders:
            run = json.loads((folder / "report.json").read_text("utf8"))
            pred = json.loads((folder / name / "predict.json").read_text("utf8"))
            chosen = set(pred["physical_id_set"])
            by_ta = {ta: {ids} if isinstance(ids, str) else set(ids) for ta, ids in pred["ta_physical_ids"].items()}
            hits = [a for a in anchors if a["physical_id"] in chosen]
            matched = [a for a in anchors if a["physical_id"] in by_ta.get(a["ta"], ())]
            data[folder.name] = {"image": run["digest"], "phys_tp": len(hits), "phys_fn": len(anchors) - len(hits),
                                 "unjudged_selected": len(chosen) - len(hits), "native_evidence_with_expected_ta": len(matched),
                                 "correctly_anchored_tactics": sorted({a["ta"] for a in matched}),
                                 "emitted_tactics": {ta: len(ids) for ta, ids in by_ta.items()}}
        report[name] = data
    dump(root / "release-comparison.json", report)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--compare", type=Path, nargs=2, metavar=("OLD", "NEW"))
    args = parser.parse_args()
    result = score_releases(args.root, args.compare) if args.compare else prepare(args.root)
    print(json.dumps(result, indent=2))

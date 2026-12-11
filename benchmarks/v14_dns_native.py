"""Paired secondary panel: change only the DNS representation, preserving sensors and IDs."""

import argparse
from collections import Counter, defaultdict
from pathlib import Path
import json
import re

from .v14_holdout import AIT, ARCHIVES, STREAMS, ait_stream, digest, scene, verify, write_json


KIND = re.compile(r"dnsmasq\[\d+\]: (query\[|forwarded |reply |cached |config )")


def native(raw, counts, roles):
    with (raw / "labels" / "dnsmasq.log").open(encoding="utf-8") as source:
        by_line = {}
        for line in source:
            rec = json.loads(line)
            if rec["line"] in by_line or not rec["labels"]:
                raise ValueError("Invalid native label")
            by_line[rec["line"]] = rec["labels"]
    with (raw / "gather" / "dnsmasq.log").open(encoding="utf-8") as source:
        for ordinal, line in enumerate(source, 1):
            labels = by_line.pop(ordinal, [])
            text = line.rstrip("\r\n")
            match = KIND.search(text)
            role = match[1].rstrip(" [") if match else "other"
            counts[role]["positive" if labels else "negative"] += 1
            roles[role].append(ordinal)
            yield ordinal, text, labels
    if by_line:
        raise ValueError("Native label outside the recording")


def prepare(base, out):
    if out.exists():
        raise FileExistsError(out)
    scenes, roles_manifest = [], {}
    for i, deployment in enumerate(ARCHIVES, 1):
        raw = base / "ait" / "raw" / deployment
        for part in ("gather", "labels"):
            for name in STREAMS:
                verify(raw / part / name, base)
        counts = defaultdict(Counter)
        roles = defaultdict(list)
        streams = [(name, "data/" + path.replace("/logs/", "/"), ait_stream(raw, name, Counter()))
                   for name, path in STREAMS.items() if name != "dnsmasq.log"]
        streams.append(("dnsmasq.log", "data/inet-firewall/dnsmasq.log", native(raw, counts, roles)))
        case = f"raw-{i:02}"
        item = scene(out, case, deployment, streams)
        item["dns_original_record_types"] = counts
        scenes.append(item)
        roles_path = out / "truth" / (case + ".roles")
        write_json(roles_path, roles)
        roles_manifest[case] = roles_path.name
    checksums = {f.relative_to(out).as_posix(): digest(f.read_bytes())
                 for part in ("blind", "truth") for f in sorted((out / part).rglob("*")) if f.is_file()}
    spec = {"source": AIT, "panels": {"native": scenes}, "fixture_sha256": checksums, "ordinals": roles_manifest,
            "definition": "Secondary matched input. Complete original firewall dnsmasq stream including queries, "
                          "forwards, replies and all other lines. Native original physical IDs and Linux streams "
                          "match the primary panel. Use all publisher-positive and publisher-negative IDs. "
                          "Report line types, step coverage, false alerts, and pairwise per-scene changes. "
                          "Count DNS records separately from host records. Do not combine this panel with primary "
                          "totals: the captures and most physical IDs overlap."}
    write_json(out / "manifest.json", spec)
    print(digest((out / "manifest.json").read_bytes()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("primary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    prepare(args.primary, args.output)

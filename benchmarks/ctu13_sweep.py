"""Replay fixed byte ranges from the original CTU-13 scenario 3 Bro conn.log."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from urllib.request import Request, urlopen


BASE = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-44/"
MIB = 1024 ** 2
OFFSETS = (96, 160, 320, 480, 640)
FIELDS = ("ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes "
          "conn_state local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes "
          "tunnel_parents").split()
# The authors identify these three workstations as normal; this evaluation
# excludes other department clients and the three less certain server labels.
NORMAL = {"147.32.84.170", "147.32.84.134", "147.32.84.164"}
INFECTED = "147.32.84.165"


def fetch(directory, offset):
    path = directory / f"ctu13-s3-{offset}m-8m.log"
    if not path.exists():
        start = offset * MIB
        end = start + 8 * MIB - 1
        request = Request(BASE + "bro/conn.log", headers={"Range": f"bytes={start}-{end}"})
        with urlopen(request, timeout=60) as response:
            if response.status != 206 or not response.headers["Content-Range"].startswith(f"bytes {start}-{end}/"):
                raise ValueError("Expected exact byte range")
            data = response.read()
        if len(data) != 8 * MIB:
            raise ValueError("Incomplete byte range")
        path.write_bytes(data)
    data = path.read_bytes()
    if len(data) != 8 * MIB:
        raise ValueError("Invalid cached input")
    return data



PINS = dict(zip(OFFSETS, (
    "f99f2da2745ed0e5ec9cd2840421831c8f87f01a6c70412fa0eff21ca545d613",
    "501b7da746fb04adf393249326b2373b799224443a75751e8d69543503afff46",
    "385741cfdd56fe62c9dc566c077c7815356fd7fce6a200f27511cfc3f994f17e",
    "572801e134e0256ea42c8f71d9dd1465af444a0455a7e469ccf51a01acd36e7b",
    "65087bbc68d6871e1063cc127cf7eda4d59ac496bfe233e129b49f2d3afe6dfa",
)))
CONTROL_PINS = {
    18: "dd4a46a41cb9400d169787994f4c372cba0e8147860f2b65e795e9a53463b512",
    21: "daab4a069c35e9c66241f8bc54b8aab11ab46fc4071257ba67433751ef0bc07a",
    28: "a7ddc9b2062506e9300bf26fafecd8f2cc6bcbca88ab0e2c75a52e1fd59e5f13",
    33: "02bace3f6d89b9732854208c8bb6f01cc1c1fd4cbf7c0e5ec01235e0ed0f3a79",
}


def checked(data, pin):
    if hashlib.sha256(data).hexdigest() != pin:
        raise ValueError("Fixture checksum mismatch")
    return data


def botnet_rows(directory, offset):
    data = checked(fetch(directory, offset), PINS[offset])
    for number, line in enumerate(data.splitlines()[1:-1], 1):
        values = line.decode().split("\t")
        if len(values) != len(FIELDS):
            raise ValueError("Invalid original connection")
        row = dict(zip(FIELDS, values))
        source = row["id.orig_h"]
        if source not in NORMAL and source != INFECTED:
            continue
        # Author's timeline and notice.log link scanning to this actor/service.
        # Its failed connections are an action proxy, not per-row ground truth.
        label = ("normal" if source in NORMAL else "scan_proxy" if row["id.resp_p"] == "22"
                 and row["proto"] == "tcp" and row["conn_state"] in {"S0", "REJ"} else "unjudged")
        yield f"{offset}m-line-{number}", row, label


def normal_rows(directory, capture):
    path = directory / f"normal-{capture}.log"
    if not path.exists():
        url = f"https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-{capture}/bro/conn.log"
        with urlopen(url, timeout=60) as response:
            path.write_bytes(checked(response.read(), CONTROL_PINS[capture]))
    data = checked(path.read_bytes(), CONTROL_PINS[capture])
    fields = []
    for number, line in enumerate(data.decode().splitlines(), 1):
        if line.startswith("#fields\t"):
            fields = line.split("\t")[1:]
        elif not line.startswith("#"):
            values = line.split("\t")
            if not fields or len(fields) != len(values):
                raise ValueError("Invalid original connection")
            yield f"{capture}-line-{number}", dict(zip(fields, values)), "normal"


def write_scene(root, name, records):
    rel = "data/ctu/conn.json"
    scene = root / "blind" / name
    path = scene / rel
    path.parent.mkdir(parents=True)
    truth = {"positive_ids": [], "negative_ids": []}
    index, counts = {}, Counter()
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for line, (ident, row, label) in enumerate(records, 1):
            handle.write(json.dumps(row) + "\n")
            index[ident] = {"filepath": rel, "linenumber": line}
            if label != "unjudged":
                truth["negative_ids" if label == "normal" else "positive_ids"].append(ident)
            counts[label] += 1
            if row["proto"] == "tcp" and row["conn_state"] in {"S0", "REJ"}:
                counts["failed_tcp_" + label] += 1
    (scene / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")
    (root / "truth").mkdir(exist_ok=True)
    (root / "truth" / (name + ".json")).write_text(json.dumps(truth), encoding="utf-8")
    return counts


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cache", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    args.cache.mkdir(exist_ok=True, parents=True)
    args.output.mkdir(parents=True)
    manifest = {}
    for offset in OFFSETS:
        key = f"ctu13-chunk-{offset}"
        manifest[key] = write_scene(args.output, key, botnet_rows(args.cache, offset))
    for capture in CONTROL_PINS:
        key = f"ctu-normal-{capture}"
        manifest[key] = write_scene(args.output, key, normal_rows(args.cache, capture))
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest))

"""Prepare the independent Windows EVTX and Zeek holdout for the frozen v11 image."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote
from urllib.request import Request, urlopen
from xml.etree import ElementTree as ET

from .otrf import HOSTNAME, sha256, source_file, source_group


EVTX_REV = "4ceed2f4706daf601c212a8f91c113dd85349a2c"
EVTX_PROJECT = f"https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/{EVTX_REV}/"
EVTX_RAW = f"https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/{EVTX_REV}/"
EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
NETWORK_DATASET = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Capture-Malicious-Malware-GPC-1-1/"
NETWORK_URL = f"{NETWORK_DATASET}zeek/conn.log.labeled"
NETWORK_SIZE = 1_337_136_241
CONTEXT = {
    "ssl": "6674ea375383cae4e51a0f71e339f5a723a9d899c437feb617d2ae1169accc5e",
    "x509": "f6928aef5416bd3d4d10ff382a410383eef36a4ebce5c6ea822c5a5d5322b163",
}


@dataclass(frozen=True)
class HostSample:
    scene: str
    local: str
    remote: str
    digest: str
    records: int


@dataclass(frozen=True)
class NetworkSlice:
    scene: str
    local: str
    offset: int
    size: int
    digest: str


HOST_SAMPLES = (
    HostSample("v11-host-a", "host-public-a.evtx", "Execution/Sysmon_Exec_CompiledHTML.evtx",
               "c139f6920de2f2712137589196ab733d2566cd211e4f8dca62fd7f35a88fb21e", 2),
    HostSample("v11-host-b", "host-public-b.evtx", "Discovery/discovery_psloggedon.evtx",
               "aa2f3ad059952502d159ead3225a6dac6f2903d76f2ce8f503933deb46af7f07", 4),
    HostSample("v11-host-c", "host-public-c.evtx", "Discovery/dicovery_4661_net_group_domain_admins_target.evtx",
               "3e1451e5d8845360044e11807219073a289c9183142a7032bbee2796d2577a37", 63),
)
NETWORK_SAMPLES = (
    NetworkSlice("v11-net-a", "network-public-a.prefix", 0, 2_097_152,
                 "155a73f806b7aff32aa5a07980e644312af4c9a5eb42ecdc502efbad2fcd47aa"),
    NetworkSlice("v11-net-b", "network-public-b.slice", NETWORK_SIZE // 5, 524_288,
                 "4a31b7643b3414d9de3b3148e834ffefa692cfd6d50a6acf5f4f65051a309217"),
    NetworkSlice("v11-net-c", "network-public-c.slice", NETWORK_SIZE // 2, 524_288,
                 "e1d5919b48279e287f47680ee7998c80b387f73b6ee0440f7da78a9d9105e429"),
    NetworkSlice("v11-net-d", "network-public-d.slice", NETWORK_SIZE * 4 // 5, 524_288,
                 "42e664ad0b8281690b4f7d3ea06331fd64d8164a0b3f34be0f48d0d312d1c6be"),
)


def _record_id(scene: str, stream: str, ordinal: int) -> str:
    encoded = f"{scene}:{stream}:{ordinal}".encode()
    return "pr-" + hashlib.blake2s(encoded, digest_size=12).hexdigest()


def _evidence(scene: str, event: ET.Element) -> bool:
    event_id = event.findtext("{*}System/{*}EventID")
    values = {item.attrib.get("Name", "").casefold(): (item.text or "").casefold()
              for item in event.findall("{*}EventData/{*}Data")}
    if scene == "v11-host-a":
        image = values.get("image", "").rsplit("\\", 1)[-1]
        parent = values.get("parentimage", "").rsplit("\\", 1)[-1]
        command = values.get("commandline", "")
        return event_id == "1" and (image == "hh.exe" and ".chm" in command or parent == "hh.exe")
    if scene == "v11-host-b":
        name = values.get("relativetargetname", "").strip("\\")
        return event_id == "5145" and name in {"srvsvc", "winreg", "wkssvc", "samr"}
    object_name = values.get("objectname", "")
    return (event_id == "4661" and object_name.endswith("-512")
            and "group" in values.get("objecttype", ""))


def _host(root: Path, stage: Path, sample: HostSample) -> tuple[dict, dict]:
    local = source_file(root / "raw" / sample.local, EVTX_RAW + quote(sample.remote), sample.digest)
    # Query the file as data only. The local Windows event service reads the existing EVTX.
    payload = subprocess.run(
        ["wevtutil.exe", "qe", str(local), "/lf:true", "/f:xml", "/rd:false", "/e:Events"],
        check=True, capture_output=True, timeout=30,
    ).stdout
    records = ET.fromstring(payload)
    ET.register_namespace("", EVENT_NAMESPACE)
    groups = defaultdict(list)
    index = {}
    positive = []
    for ordinal, event in enumerate(records, 1):
        host = (event.findtext("{*}System/{*}Computer") or "").lower()
        if not HOSTNAME.fullmatch(host):
            raise ValueError(f"Missing or invalid event host in {sample.scene}")
        channel = event.findtext("{*}System/{*}Channel") or ""
        group = source_group(channel.casefold())
        relative = f"data/{host}/windows_event_{group}.xml"
        groups[relative].append(ET.tostring(event, encoding="unicode"))
        ident = _record_id(sample.scene, "windows", ordinal)
        index[ident] = {"filepath": relative, "linenumber": len(groups[relative])}
        if _evidence(sample.scene, event):
            positive.append(ident)
    if len(index) != sample.records or len(positive) != 2:
        raise ValueError(f"Windows sample differs from pinned event counts: {sample.scene}")
    for relative, events in groups.items():
        target = stage / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(events) + "\n", encoding="utf-8")
    return index, {
        "positive_ids": positive,
        "negative_ids": [],
        "source": EVTX_PROJECT + quote(sample.remote),
        "source_sha256": sample.digest,
        "label_method": "Direct witnesses cross-checked against the archived lab sample description.",
        "notes": ["Pinned exported sample. All other events remain unjudged."],
    }


def _range(path: Path, sample: NetworkSlice) -> bytes:
    if not path.exists():
        end = sample.offset + sample.size - 1
        request = Request(NETWORK_URL, headers={
            "Range": f"bytes={sample.offset}-{end}", "Accept-Encoding": "identity",
        })
        with urlopen(request, timeout=20) as response:
            expected = f"bytes {sample.offset}-{end}/{NETWORK_SIZE}"
            if response.status != 206 or response.headers.get("Content-Range") != expected:
                raise ValueError(f"Source did not return the pinned range for {sample.scene}")
            data = response.read(sample.size + 1)
        if hashlib.sha256(data).hexdigest() != sample.digest:
            raise ValueError(f"Digest mismatch for {sample.scene}")
        path.write_bytes(data)
    if path.stat().st_size != sample.size or sha256(path) != sample.digest:
        raise ValueError(f"Digest or size mismatch for {path}")
    return path.read_bytes()


def _context(root: Path) -> tuple[list[dict], list[dict]]:
    def records(kind: str) -> list[dict]:
        path = source_file(
            root / "raw" / f"network-context-{kind}.log",
            f"{NETWORK_DATASET}zeek/{kind}.log", CONTEXT[kind],
        )
        fields = []
        rows = []
        with path.open(encoding="utf-8") as lines:
            for line in lines:
                line = line.rstrip("\r\n")
                if line.startswith("#fields\t"):
                    fields = line.split("\t")[1:]
                elif line and not line.startswith("#"):
                    rows.append(dict(zip(fields, line.split("\t"), strict=True)))
        return rows

    return records("ssl"), records("x509")


def _network(root: Path, stage: Path, sample: NetworkSlice, schema: list[str],
             context: tuple[list[dict], list[dict]]) -> tuple[dict, dict]:
    raw = _range(root / "raw" / sample.local, sample)
    # Exclude a potentially incomplete leading/trailing line at each byte boundary.
    lines = raw.split(b"\n")[int(sample.offset > 0):-1]
    index = {}
    positive = []
    negative = []
    connections = []
    for line in lines:
        if not line.strip() or line.startswith(b"#"):
            continue
        record = dict(zip(schema, line.decode().split(), strict=True))
        label = record.pop("label").casefold()
        del record["detailedlabel"]
        connections.append(record)
        ident = _record_id(sample.scene, "conn", len(connections))
        if label == "malicious":
            positive.append(ident)
        elif label == "benign":
            negative.append(ident)
        elif label != "unknown":
            raise ValueError(f"Unexpected published flow label in {sample.scene}")

    uids = {row["uid"] for row in connections}
    tls = [row for row in context[0] if row["uid"] in uids]
    fingerprints = {item for row in tls for key in ("cert_chain_fps", "client_cert_chain_fps")
                    for item in row[key].split(",") if item not in {"-", "(empty)"}}
    certificates = [row for row in context[1] if row["fingerprint"] in fingerprints]
    target = stage / "data" / "sensor"
    target.mkdir(parents=True)
    for stream, rows in (("conn", connections), ("ssl", tls), ("x509", certificates)):
        if not rows:
            continue
        relative = f"data/sensor/{stream}.json"
        with (stage / relative).open("w", encoding="utf-8", newline="\n") as output:
            for number, record in enumerate(rows, 1):
                ident = _record_id(sample.scene, stream, number)
                index[ident] = {"filepath": relative, "linenumber": number}
                output.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    return index, {
        "positive_ids": positive,
        "negative_ids": negative,
        "source": NETWORK_DATASET + "README.html",
        "source_sha256": sample.digest,
        "byte_range": [sample.offset, sample.offset + sample.size - 1],
        "context_sha256": CONTEXT,
        "label_method": "Publisher's manual per-flow labels, stripped before blind evaluation.",
        "notes": [
            "Four fixed byte ranges of one unrelated public network capture, not four independent campaigns.",
            "TLS and X.509 links supply context where available. Linked context is unjudged.",
            "The capture is intentionally left at its natural, highly imbalanced class frequencies.",
        ],
    }


def prepare(root: Path) -> dict[str, int]:
    for subdirectory in ("raw", "blind", "truth"):
        (root / subdirectory).mkdir(parents=True, exist_ok=True)
    samples = [*HOST_SAMPLES, *NETWORK_SAMPLES]
    if any((root / "blind" / sample.scene).exists() or
           (root / "truth" / f"{sample.scene}.json").exists() for sample in samples):
        raise FileExistsError(f"Choose a fresh benchmark root: {root}")
    first = NETWORK_SAMPLES[0]
    prefix = _range(root / "raw" / first.local, first)
    schema = next(line.decode().split()[1:] for line in prefix.splitlines()
                  if line.startswith(b"#fields"))
    context = _context(root)
    counts = {}
    with TemporaryDirectory(dir=root) as temp:
        staging = Path(temp)
        for sample in samples:
            target = staging / sample.scene
            if isinstance(sample, HostSample):
                index, truth = _host(root, target, sample)
            else:
                index, truth = _network(root, target, sample, schema, context)
            positive, negative = set(truth["positive_ids"]), set(truth["negative_ids"])
            if not index or positive & negative or not (positive | negative) <= index.keys():
                raise ValueError(f"Inconsistent ground truth for {sample.scene}")
            (target / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")
            (staging / f"{sample.scene}.json").write_text(json.dumps(truth, indent=2) + "\n",
                                                         encoding="utf-8")
            counts[sample.scene] = len(index)
        for sample in samples:
            truth = f"{sample.scene}.json"
            (staging / sample.scene).replace(root / "blind" / sample.scene)
            (staging / truth).replace(root / "truth" / truth)
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.root.resolve()), indent=2))


if __name__ == "__main__":
    main()

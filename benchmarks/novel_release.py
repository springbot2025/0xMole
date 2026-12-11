"""Prepare an independent public host and network holdout for a frozen detector."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from .otrf import DATA_REV, HOSTNAME, render_event, source_file, source_group


OTRF_RELEASE = f"https://github.com/OTRF/Security-Datasets/blob/{DATA_REV}/datasets/atomic"
OTRF_RAW = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{DATA_REV}/datasets/atomic"
NET_SOURCE = (
    "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-21-1/"
)
NET_MEMBER = "2018-10-03-15-22-32-192.168.100.113-zeek-conn-log.labeled"
NET_DIGEST = "b63db259aead078f50fc150aa97ace4d1f69576e1245334962759d978ce437eb"
NET_LABELS = {
    "Malicious": "positive",
    "Benign": "negative",
}


@dataclass(frozen=True)
class HostCapture:
    scene: str
    local: str
    remote: str
    digest: str
    member: str
    metadata: str
    count: int
    witnesses: int


HOST_CAPTURES = (
    HostCapture(
        "release-a", "win-b.zip", "windows/defense_evasion/host/wmic_remote_xsl_jscript.zip",
        "f5766221059189dafc8b826abeecd46708bb8e5b21a480ecad6aa0a37f382320",
        "wmic_remote_xsl_jscript_2020-10-1802171958.json", "SDWIN-201017061100.yaml",
        1364, 3,
    ),
    HostCapture(
        "release-b", "win-d.zip", "windows/persistence/host/cmd_userinitmprlogonscript_batch.zip",
        "53a01d6976b7567a2464628d850c51cc48b1a91a932cd2b0e110a510bcedf858",
        "cmd_userinitmprlogonscript_batch_2020-10-1922471810.json", "SDWIN-201019224718.yaml",
        122, 3,
    ),
)


def _record_id(scene: str, ordinal: int) -> str:
    encoded = f"{scene}:{ordinal}".encode()
    return "pr-" + hashlib.blake2s(encoded, digest_size=12).hexdigest()


def _witness(scene: str, record: dict) -> bool:
    """Identify only the exact publisher-documented activity in its own trace."""
    get = {key.casefold(): str(value).casefold() for key, value in record.items()}.get
    command = get("commandline", "")
    program = get("image", get("newprocessname", "")).rsplit("\\", 1)[-1]
    parent = get("parentimage", get("parentprocessname", "")).rsplit("\\", 1)[-1]
    event_id = record["EventID"]
    if scene == "release-a":
        if event_id in {1, 4688} and program == "wmic.exe":
            return ".xsl" in command and ("http://" in command or "https://" in command)
        parent_command = get("parentcommandline", "")
        return (event_id == 1 and parent == "wmic.exe"
                and ".xsl" in parent_command
                and ("http://" in parent_command or "https://" in parent_command))
    if event_id in {1, 4688} and program == "reg.exe":
        return "userinitmprlogonscript" in command
    return (event_id == 13 and get("targetobject", "").endswith("\\userinitmprlogonscript")
            and bool(get("details", "")))


def _host_scene(root: Path, stage: Path, capture: HostCapture) -> tuple[dict, dict]:
    archive = source_file(root / "raw" / capture.local, f"{OTRF_RAW}/{capture.remote}",
                          capture.digest)
    index = {}
    line_counts = defaultdict(int)
    positive = []
    with ExitStack() as stack:
        zipped = stack.enter_context(ZipFile(archive))
        logs = stack.enter_context(zipped.open(capture.member))
        streams = {}
        for ordinal, row in enumerate(logs, 1):
            if not row.strip():
                continue
            record = json.loads(row)
            host = record["Hostname"].lower()
            if not HOSTNAME.fullmatch(host):
                raise ValueError(f"Invalid telemetry host on source line {ordinal}")
            group = source_group(record["Channel"].lower())
            timestamp = record["TimeCreated"].removesuffix("Z")
            path = f"data/{host}/windows_event_{group}.xml"
            if path not in streams:
                log = stage / path
                log.parent.mkdir(parents=True, exist_ok=True)
                streams[path] = stack.enter_context(log.open("w", encoding="utf-8", newline="\n"))
            streams[path].write(render_event(record, timestamp) + "\n")
            line_counts[path] += 1
            record_id = _record_id(capture.scene, ordinal)
            index[record_id] = {"filepath": path, "linenumber": line_counts[path]}
            if _witness(capture.scene, record):
                positive.append(record_id)
    if len(index) != capture.count or len(positive) != capture.witnesses:
        raise ValueError(f"Unexpected record or witness count for {capture.scene}")
    return index, {
        "positive_ids": positive,
        "negative_ids": [],
        "source": [f"{OTRF_RELEASE}/_metadata/{capture.metadata}",
                   f"{OTRF_RELEASE}/{capture.remote}"],
        "label_method": "Direct cross-check of the publisher-documented activity against recorded process and event fields.",
        "notes": ["Anchors only. All other host records are unjudged."],
    }


def _zeek_scene(root: Path, stage: Path, scene: str) -> tuple[dict, dict]:
    log = source_file(root / "raw" / "zeek-b.log", NET_SOURCE + NET_MEMBER, NET_DIGEST)
    relative = "data/sensor/conn.json"
    target = stage / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    fields = []
    index = {}
    positive = []
    negative = []
    with log.open(encoding="utf-8") as lines, target.open("w", encoding="utf-8", newline="\n") as out:
        for ordinal, line in enumerate(lines, 1):
            if line.startswith("#fields"):
                fields = line.split()[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            columns = line.split()
            if len(columns) != len(fields):
                raise ValueError(f"Unknown Zeek field count on source line {ordinal}")
            record = dict(zip(fields, columns, strict=True))
            recognized = NET_LABELS.get(record.pop("label"))
            del record["detailed-label"]
            record_id = _record_id(scene, ordinal)
            index[record_id] = {"filepath": relative, "linenumber": len(index) + 1}
            if recognized == "positive":
                positive.append(record_id)
            elif recognized == "negative":
                negative.append(record_id)
            out.write(json.dumps(record, separators=(",", ":")) + "\n")
    if (len(index), len(positive), len(negative)) != (3286, 14, 3272):
        raise ValueError("Unexpected Zeek record or label counts")
    return index, {
        "positive_ids": positive,
        "negative_ids": negative,
        "source": [NET_SOURCE, "https://www.stratosphereips.org/datasets-iot23"],
        "label_method": "The published manual per-flow labels, removed before generating the blind input.",
        "notes": ["Network-only IoT capture. The labels refer to flows, not enterprise endpoint activity."],
    }


def prepare(root: Path) -> list[dict]:
    names = [capture.scene for capture in HOST_CAPTURES] + ["release-c"]
    for directory in ("blind", "truth", "raw"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    for name in names:
        if (root / "blind" / name).exists() or (root / "truth" / f"{name}.json").exists():
            raise FileExistsError(f"Choose a fresh benchmark root: {root}")
    summary = []
    with TemporaryDirectory(dir=root) as temporary:
        staging = Path(temporary)
        for name in names:
            stage = staging / name
            capture = next((item for item in HOST_CAPTURES if item.scene == name), None)
            if capture is None:
                index, truth = _zeek_scene(root, stage, name)
            else:
                index, truth = _host_scene(root, stage, capture)
            (stage / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")
            (staging / f"{name}.json").write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
            summary.append({"scene": name, "records": len(index)})
        for name in names:
            (staging / name).replace(root / "blind" / name)
            (staging / f"{name}.json").replace(root / "truth" / f"{name}.json")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.root.resolve()), indent=2))


if __name__ == "__main__":
    main()

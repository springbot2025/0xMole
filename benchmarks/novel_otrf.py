"""Adapt three independent, published OTRF atomic host recordings for local evaluation."""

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


PROJECT = f"https://github.com/OTRF/Security-Datasets/blob/{DATA_REV}/datasets/atomic"
RAW = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{DATA_REV}/datasets/atomic"


@dataclass(frozen=True)
class Anchor:
    """A reviewed source record tied to the recording's documented activity."""

    line: int
    event_id: int
    label: str


@dataclass(frozen=True)
class Recording:
    scene: str
    category: str
    filename: str
    member: str
    digest: str
    metadata: str
    count: int
    anchors: tuple[Anchor, ...]


# Offsets are one-based in the original pinned JSONL, never detector output.
# Only evidence directly identifying the named actions is reviewed.
RECORDINGS = (
    Recording(
        "otrf-atomic-logging", "defense_evasion",
        "cmd_disable_eventlog_service_startuptype_modification_via_registry.zip",
        "cmd_disable_eventlog_service_startuptype_modification_via_registry.json",
        "4312946d5bb0883e691da3b1130d4179b951a413278b450a75c05d56a2858a1a",
        "SDWIN-220708104215.yaml", 7491,
        (
            Anchor(85, 4688, "Security process creation for change to event logging"),
            Anchor(5897, 1, "Sysmon process creation for the same change"),
            Anchor(6256, 13, "Registry confirms EventLog startup type changed to disabled"),
        ),
    ),
    Recording(
        "otrf-atomic-memory", "credential_access",
        "rdp_interactive_taskmanager_lsass_dump.zip",
        "rdp_interactive_taskmanager_lsass_dump_2020-09-22043748.json",
        "a7761e64c891162e949afebf367084a6dddd2f3dac7b91bce870fcf9f6206fba",
        "SDWIN-191027055035.yaml", 5489,
        (
            Anchor(3459, 1, "Creation of the exact process involved in the dump"),
            Anchor(4927, 10, "Direct access tied to the dump creation by process GUID"),
            Anchor(4928, 11, "Creation of the recorded dump artifact"),
            Anchor(4937, 10, "Additional direct access from the same process within 31 ms"),
        ),
    ),
    Recording(
        "otrf-atomic-task", "lateral_movement",
        "schtask_create.zip", "schtask_create_2020-12-1907003032.json",
        "74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de",
        "SDWIN-201219070027.yaml", 1041,
        (
            Anchor(66, 4688, "Security process creation for the remote task registration"),
            Anchor(480, 1, "Sysmon process creation for the same registration"),
            Anchor(579, 4698, "Security confirms the remote task creation"),
            Anchor(604, 106, "Task Scheduler records the same registration"),
            Anchor(605, 140, "Task Scheduler records the same named task within the same timestamp"),
        ),
    ),
)


def adapt(root: Path, recording: Recording) -> dict:
    scene = root / "blind" / recording.scene
    truth_path = root / "truth" / f"{recording.scene}.json"
    if scene.exists() or truth_path.exists():
        raise FileExistsError(f"Choose a new benchmark root: {root}")
    for path in (scene.parent, truth_path.parent, root / "raw"):
        path.mkdir(parents=True, exist_ok=True)
    archive_path = f"windows/{recording.category}/host/{recording.filename}"
    archive = source_file(root / "raw" / recording.filename, f"{RAW}/{archive_path}",
                          recording.digest)
    expected = {item.line: item for item in recording.anchors}

    indexed = {}
    numbers = defaultdict(int)
    labels = []
    with TemporaryDirectory(dir=root) as staging:
        tmp_scene = Path(staging) / "scene"
        with ExitStack() as stack:
            zipped = stack.enter_context(ZipFile(archive))
            telemetry = stack.enter_context(zipped.open(recording.member))
            streams = {}
            for ordinal, raw in enumerate(telemetry, 1):
                if not raw.strip():
                    continue
                item = json.loads(raw)
                host = item["Hostname"].lower()
                if not HOSTNAME.fullmatch(host):
                    raise ValueError(f"Unexpected hostname at record {ordinal}")
                group = source_group(item["Channel"].lower())
                # Collector time is consistent across channels. The Sysmon
                # field UtcTime has an inconsistent timezone in two captures.
                stamp = item["@timestamp"].removesuffix("Z")
                relative = f"data/{host}/windows_event_{group}.xml"
                if relative not in streams:
                    target = tmp_scene / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    streams[relative] = stack.enter_context(target.open("w", encoding="utf-8", newline="\n"))
                streams[relative].write(render_event(item, stamp) + "\n")
                numbers[relative] += 1
                ident = hashlib.blake2s(f"{recording.scene}:{ordinal}".encode(), digest_size=12).hexdigest()
                physical_id = f"pr-{ident}"
                indexed[physical_id] = {"filepath": relative, "linenumber": numbers[relative]}
                if anchor := expected.get(ordinal):
                    if item["EventID"] != anchor.event_id:
                        raise ValueError(f"Unexpected event at reviewed record {ordinal}")
                    labels.append({
                        "physical_id": physical_id, "source_line": ordinal, "host": host,
                        "provider": item["Channel"], "timestamp": item["@timestamp"],
                        "event_id": anchor.event_id, "description": anchor.label,
                    })
        if len(indexed) != recording.count or len(labels) != len(expected):
            raise ValueError(f"Unexpected counts for {recording.scene}")
        truth = {
            "source": [f"{PROJECT}/_metadata/{recording.metadata}", f"{PROJECT}/{archive_path}"],
            "label_method": "Published scenario description and exact manually reviewed raw telemetry offsets.",
            "notes": [
                "A separate atomic lab recording; coverage measures the listed action evidence.",
                "Every unlisted event is unjudged. There are no explicit negative labels.",
                "XML events use collector UTC timestamps consistently across channels.",
            ],
            "positive_ids": [item["physical_id"] for item in labels],
            "negative_ids": [],
            "events": labels,
        }
        (tmp_scene / "Label_Index.json").write_text(json.dumps(indexed), encoding="utf-8")
        tmp_truth = Path(staging) / "truth.json"
        tmp_truth.write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
        tmp_scene.replace(scene)
        tmp_truth.replace(truth_path)
    return {"scene": recording.scene, "indexed": len(indexed), "positive": len(labels)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    print(json.dumps([adapt(args.root.resolve(), recording) for recording in RECORDINGS], indent=2))


if __name__ == "__main__":
    main()

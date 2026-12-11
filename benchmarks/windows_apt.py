"""Adapt the public Windows-APT 2025 V3 CSVs to a partial-label log benchmark.

Data by Maryam Mozaffari, Abbas Yazdinejad and Ali Dehghantanha, CC BY 4.0.
Source: https://doi.org/10.17632/b8fmtzvpy8.3
Companion paper: https://doi.org/10.1016/j.dib.2026.112569
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from io import TextIOWrapper
from pathlib import Path, PurePosixPath, PureWindowsPath
from xml.etree import ElementTree as ET
from zipfile import ZipFile


SOURCE = "https://data.mendeley.com/datasets/b8fmtzvpy8/3"
SYSTEM_PREFIX = "_source.data.win.system."
EVENT_PREFIX = "_source.data.win.eventdata."
PERIOD_RE = re.compile(r"^\d{1,2}(?:-[\w-]+)?-(?:October|November|December)(?:-P[12])?$")
PERIOD_START = re.compile(r"^(\d+)(?:-\d+)?-(October|November|December)")
MONTHS = {"October": 10, "November": 11, "December": 12}
ILLEGAL_XML_TEXT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
XML_SYSTEM_FIELDS = {
    "eventid": "EventID", "eventrecordid": "EventRecordID", "channel": "Channel",
    "computer": "Computer", "keywords": "Keywords", "version": "Version",
    "level": "Level", "opcode": "Opcode", "task": "Task",
}
BENIGN_WAZUH = r"c:\program files (x86)\ossec-agent\wazuh-agent.exe"
BENIGN_NET = r"c:\windows\syswow64\net.exe"
EMULATION_AGENTS = {
    r"c:\users\public\caldera-agent3.exe",
    r"c:\users\public\splunkd.exe",
}


def _date_order(member: str) -> tuple[int, int, str]:
    name = PurePosixPath(member).stem
    match = PERIOD_START.match(name)
    if not match:
        raise ValueError(f"Unrecognized period name: {name}")
    return MONTHS[match[2]], int(match[1]), name


def _sha256_stream(stream) -> str:
    digest = hashlib.sha256()
    while block := stream.read(1024 * 1024):
        digest.update(block)
    return digest.hexdigest()


def _member_hashes(archive: ZipFile) -> dict[str, str]:
    name, = (name for name in archive.namelist() if name.endswith("/checksums.sha256"))
    result = {}
    for line in archive.read(name).decode("utf-8-sig").splitlines():
        digest, published_path = line.split(maxsplit=1)
        result[PureWindowsPath(published_path).name] = digest.lower()
    return result


def _column_fields(row: dict[str, str], prefix: str) -> dict[str, str]:
    return {
        key[len(prefix):].casefold(): value.strip()
        for key, value in row.items()
        if key and key.startswith(prefix) and isinstance(value, str) and value.strip()
    }


def _remove_export_escaping(eventdata: dict[str, str]) -> dict[str, str]:
    # The Wazuh CSV projections generally store JSON-escaped Windows paths.
    # Collapse one export escaping layer only when a structured path shows it.
    paths = ("image", "parentimage", "sourceimage", "targetimage", "targetfilename",
             "imageloaded", "processname", "newprocessname", "currentdirectory")
    escaped = any(re.match(r"^[a-z]:\\\\", eventdata.get(name, ""), re.I) for name in paths)
    if not escaped:
        return eventdata
    return {
        key: re.sub(r'\\([\\"])', r"\1", value)
        for key, value in eventdata.items()
    }


def _xml_log(system: dict[str, str], fields: dict[str, str]) -> bytes:
    event = ET.Element("Event")
    header = ET.SubElement(event, "System")
    if provider := system.get("providername"):
        ET.SubElement(header, "Provider", {"Name": provider})
    for source_name, xml_name in XML_SYSTEM_FIELDS.items():
        if value := system.get(source_name):
            ET.SubElement(header, xml_name).text = value
    if timestamp := system.get("systemtime"):
        ET.SubElement(header, "TimeCreated", {"SystemTime": timestamp})
    process_id = system.get("processid")
    if process_id:
        execution = {"ProcessID": process_id}
        if thread_id := system.get("threadid"):
            execution["ThreadID"] = thread_id
        ET.SubElement(header, "Execution", execution)
    data = ET.SubElement(event, "EventData")
    for name, value in sorted(fields.items()):
        # Sysmon's RuleName can embed its configured ATT&CK tags.
        if name not in {"rulename", "ruleid", "mitretactic", "mitretechnique"}:
            ET.SubElement(data, "Data", {"Name": name}).text = ILLEGAL_XML_TEXT.sub("�", value)
    return ET.tostring(event, encoding="utf-8")


def _partial_label(system: dict[str, str], data: dict[str, str]) -> str:
    """Return a high-specificity proxy label, leaving other rows unjudged."""
    if "sysmon" not in system.get("providername", "").casefold():
        return ""
    kind = system["eventid"]
    if kind == "1":
        parent = data.get("parentimage", "").casefold()
        image = data.get("image", "").casefold()
        command = data.get("commandline", "").casefold()
        if parent in EMULATION_AGENTS and image and command:
            return "emulation_agent_child"
        if (parent == BENIGN_WAZUH and image == BENIGN_NET and
                re.search(r"(?:^|[\s\"])\b(?:accounts|user)\b", command)):
            return "wazuh_inventory"
    if kind == "10":
        source = data.get("sourceimage", "").casefold()
        target = data.get("targetimage", "").casefold()
        if (source.startswith("c:\\users\\") and
                source.endswith(r"\appdata\local\microsoft\onedrive\update\onedrivesetup.exe") and
                target == r"c:\windows\explorer.exe"):
            return "onedrive_explorer_access"
    return ""


def _record_identity(system: dict[str, str], xml: bytes) -> str:
    native = tuple(system.get(key, "") for key in
                   ("computer", "channel", "systemtime", "eventrecordid"))
    digest = hashlib.sha256("\0".join(native).casefold().encode() if all(native) else xml)
    return "pr-" + digest.hexdigest()[:32]


def _scene(archive: ZipFile, member: str, root: Path, seen: set[str]) -> dict:
    name = "windows-apt-" + PurePosixPath(member).stem.casefold()
    scene = root / "blind" / name
    path = scene / "data" / "windows_events.xml"
    path.parent.mkdir(parents=True, exist_ok=True)
    index = {}
    positives, negatives = [], []
    counts: Counter[str] = Counter()
    with TextIOWrapper(archive.open(member), encoding="utf-8-sig", newline="") as stream, path.open("wb") as out:
        out.write(b"<Events>\n")
        for row in csv.DictReader(stream):
            system = _column_fields(row, SYSTEM_PREFIX)
            event_id = system.get("eventid", "")
            if not event_id.isascii() or not event_id.isdecimal():
                counts["non_windows"] += 1
                continue
            fields = _remove_export_escaping(_column_fields(row, EVENT_PREFIX))
            xml = _xml_log(system, fields)
            physical_id = _record_identity(system, xml)
            if physical_id in seen:
                counts["duplicates"] += 1
                continue
            seen.add(physical_id)
            out.write(xml + b"\n")
            index[physical_id] = {"filepath": "data/windows_events.xml", "linenumber": len(index) + 1}
            reason = _partial_label(system, fields)
            counts[reason or "unjudged"] += 1
            if reason == "emulation_agent_child":
                positives.append(physical_id)
            elif reason:
                negatives.append(physical_id)
        out.write(b"</Events>\n")
    _write_json(scene / "Label_Index.json", index)
    _write_json(root / "truth" / f"{name}.json", {
        "positive_ids": positives,
        "negative_ids": negatives,
        "source": SOURCE,
        "label_method": "partial proxy labels using raw host telemetry",
        "notes": [
            "Sysmon process creations parented by the observed lab emulation agents are positive proxies.",
            "Wazuh inventory and OneDrive updater process events are selected negative proxies.",
            "All other Windows records are unjudged. Wazuh rule and MITRE tags are not truth.",
            "Period files can overlap. Duplicate native record identities are kept in the first period.",
            "Compare evidence recovery on the judged subset only. This corpus is not the B leaderboard.",
        ],
        "events": dict(counts),
    })
    return {
        "scene": name, "records": len(index),
        "positive": len(positives), "negative": len(negatives), **counts,
    }


def _write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Publisher's Windows-APT 2025 V3 ZIP")
    parser.add_argument("output", type=Path, help="Destination for separate blind/ and truth/ trees")
    options = parser.parse_args()
    csv.field_size_limit(2**24)
    seen: set[str] = set()
    summary = []
    with ZipFile(options.archive) as archive:
        expected_hashes = _member_hashes(archive)
        members = [name for name in archive.namelist()
                   if PurePosixPath(name).suffix == ".csv"
                   and PERIOD_RE.fullmatch(PurePosixPath(name).stem)]
        if len(members) != 16:
            raise ValueError(f"Expected 16 period CSV files, found {len(members)}")
        for member in sorted(members, key=_date_order):
            with archive.open(member) as source:
                digest = _sha256_stream(source)
            if digest != expected_hashes.get(PurePosixPath(member).name):
                raise ValueError(f"Publisher SHA-256 does not match {member}")
            summary.append(_scene(archive, member, options.output, seen))
    _write_json(options.output / "summary.json", {"source": SOURCE, "scenes": summary})
    for each in summary:
        print(f"{each['scene']}: {each['records']} records, "
              f"{each['positive']} positive proxies, {each['negative']} negative proxies")


if __name__ == "__main__":
    main()

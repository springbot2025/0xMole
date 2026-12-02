"""Prepare the collected AIT russellmitchell logs for the local DataCon scorer."""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil

from .evaluate import official_scorer


SCENE = "AIT-russellmitchell"
STEPS = (
    ("路由探测", "TA0043", {"traceroute"}),
    ("网络扫描", "TA0043", {"network_scan"}),
    ("DNS 扫描", "TA0043", {"dns_scan"}),
    ("服务扫描", "TA0043", {"service_scan"}),
    ("目录扫描", "TA0043", {"dirb"}),
    ("WordPress 扫描", "TA0043", {"wpscan"}),
    ("WebShell 上传", "TA0003", {"webshell_upload"}),
    ("WebShell 命令执行", "TA0002", {"webshell_cmd"}),
    ("账户切换与提权会话", "TA0004", {"attacker_change_user", "escalated_sudo_session"}),
    ("提权后的命令执行", "TA0002", {"escalated_command"}),
    ("DNS 外传", "TA0010", {"dnsteal"}),
)


def write_json(path: Path, value) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, separators=(",", ":"))
        handle.write("\n")


def syslog_line(stamp: datetime, host: str, app: str, pid: str, message: str) -> str:
    return f"<13>1 {stamp.isoformat()} {host} {app} {pid} - - {message}\n"


def timestamp_utc(value: str, pattern: str) -> datetime:
    return datetime.strptime(value, pattern).replace(tzinfo=timezone.utc)


def convert_audit(line: str, host: str) -> str:
    match = re.search(r"\bmsg=audit\((\d+\.\d+):\d+\):", line)
    if match is None:
        raise ValueError("Expected a timestamped auditd record")
    pid = re.search(r"\bpid=(\d+)", line)
    stamp = datetime.fromtimestamp(float(match[1]), timezone.utc)
    return syslog_line(stamp, host, "auditd", pid[1] if pid else "-", line)


def convert_auth(line: str, year: int) -> str:
    month, day, clock, host, tag, message = line.split(maxsplit=5)
    app, _, process = tag.rstrip(":").partition("[")
    stamp = timestamp_utc(f"{year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
    return syslog_line(stamp, host, app, process.rstrip("]") or "-", message)


def convert_apache_error(line: str, host: str) -> str:
    date, _, message = line.partition("] ")
    stamp = timestamp_utc(date.removeprefix("["), "%a %b %d %H:%M:%S.%f %Y")
    pid = re.search(r"\[pid (\d+)", message)
    return syslog_line(stamp, host, "apache2", pid[1] if pid else "-", message)


def convert_dns(line: str, year: int) -> str:
    month, day, clock, _, message = line.split(maxsplit=4)
    stamp = timestamp_utc(f"{year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
    record = {"ts": stamp.timestamp(), "Message": message}
    query = re.fullmatch(r"query\[([^\]]+)\] (\S+) from (\S+)", message)
    if query:
        record.update({"query": query[2], "qtype_name": query[1], "id.orig_h": query[3]})
    return json.dumps(record, ensure_ascii=False) + "\n"


def source_kind(path: Path) -> str:
    if "-access.log." in path.name:
        return "web"
    if "-error.log." in path.name:
        return "apache-error"
    return {"audit.log": "audit", "auth.log": "auth", "dnsmasq.log": "dns"}[path.name]


def convert_line(line: str, kind: str, host: str, year: int) -> str:
    if kind == "audit":
        return convert_audit(line, host)
    if kind == "auth":
        return convert_auth(line, year)
    if kind == "apache-error":
        return convert_apache_error(line, host)
    return convert_dns(line, year)


def prepare(source: Path, output: Path) -> Path:
    gather, labels = source / "gather", source / "labels"
    source_files = sorted(path.relative_to(gather) for path in gather.rglob("*") if path.is_file())
    if not source_files:
        raise ValueError(f"No source logs in {gather}")
    year = int(re.search(r"(?m)^start:\s*'(\d{4})-", (source / "dataset.yaml").read_text())[1])
    scene = output / "input" / SCENE
    scene.mkdir(parents=True)
    gold_dir = output / "gold" / SCENE
    gold_dir.mkdir(parents=True)
    index, sources, attack_ids = {}, {}, set()
    evidence_by_tag = defaultdict(set)
    for relative in source_files:
        kind = source_kind(relative)
        host = relative.parts[0].replace("_", "-")
        if kind == "web":
            adapted = f"data/{host}/web_access.log"
        elif kind == "dns":
            adapted = f"data/{host}/dns.json"
        else:
            adapted = f"data/{host}/{kind}/syslog.log"
        if adapted in sources:
            raise ValueError(f"Multiple source logs map to {adapted}")
        target = scene / adapted
        target.parent.mkdir(parents=True, exist_ok=True)
        id_prefix = f"pr-ait-russellmitchell-{host}-{kind}"
        with (gather / relative).open(encoding="utf-8") as original:
            if kind == "web":
                shutil.copyfile(gather / relative, target)
                line_count = sum(1 for _ in original)
            else:
                line_count = 0
                with target.open("w", encoding="utf-8") as converted:
                    for line_count, line in enumerate(original, 1):
                        converted.write(convert_line(line.rstrip("\n"), kind, host, year))
        index.update((f"{id_prefix}-{n}", {"filepath": adapted, "linenumber": n})
                     for n in range(1, line_count + 1))
        positive_count = 0
        with (labels / relative).open(encoding="utf-8") as label_file:
            for line in label_file:
                annotation = json.loads(line)
                physical_id = f"{id_prefix}-{annotation['line']}"
                if physical_id not in index or physical_id in attack_ids:
                    raise ValueError(f"Invalid or repeated label at {relative}:{annotation['line']}")
                attack_ids.add(physical_id)
                for tag in annotation["labels"]:
                    evidence_by_tag[tag].add(physical_id)
                positive_count += 1
        sources[adapted] = {"original": f"gather/{relative}", "line_count": line_count,
                            "labeled_records": positive_count}
    tactics = defaultdict(set)
    storyline, step_details = {}, {}
    for name, tactic, tags in STEPS:
        evidence = set().union(*(evidence_by_tag[tag] for tag in tags))
        if evidence:
            step = f"S{len(storyline) + 1}"
            storyline[step] = sorted(evidence)
            tactics[tactic].update(evidence)
            step_details[step] = {"name": name, "tactic": tactic, "ait_tags": sorted(tags),
                                  "evidence_records": len(evidence)}
    gold = {"ta_physical_ids": {ta: sorted(records) for ta, records in sorted(tactics.items())},
            "physical_id_set": sorted(attack_ids), "storyline_attack_steps": storyline}
    _, scorer = official_scorer()
    scorer.parse_gold_labels(gold)
    write_json(scene / "Label_Index.json", index)
    write_json(gold_dir / "Label.json", gold)
    detail = {"source": "AIT Log Data Set V2.1 / russellmitchell_no-pcaps.zip",
              "source_url": "https://zenodo.org/records/19483937",
              "tactic_reference": "https://www.skopik.at/ait/2023_tdsc-2.pdf#page=10",
              "total_records": len(index), "labeled_records": len(attack_ids),
              "sources": sources, "steps": step_details}
    write_json(output / "conversion.json", detail)
    return scene


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    print(prepare(args.source, args.output))


if __name__ == "__main__":
    main()

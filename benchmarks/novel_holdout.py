"""Generate fixed synthetic defensive holdout scenes with fully separate truth."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from xml.etree.ElementTree import Element, SubElement, tostring


START = 1_719_366_400
RECORD_SET = "defensive-holdout-v1"
DEFAULT_ROOT = Path(__file__).resolve().parents[1] / ".local-output" / "public-benchmark" / "novel_holdout"
PROVENANCE = "Deterministic synthetic telemetry. Scenario intent and record truth were fixed before running a detector."
PROVIDER = {"security": "Microsoft-Windows-Security-Auditing",
            "sysmon": "Microsoft-Windows-Sysmon", "system": "Service Control Manager"}


def timestamp(second: int) -> str:
    return datetime.fromtimestamp(START + second, timezone.utc).isoformat().replace("+00:00", "Z")


def save_json(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8", newline="\n")


class Scene:
    def __init__(self, ident: str, description: str) -> None:
        self.ident = ident
        self.description = description
        self.files: dict[str, list[str]] = defaultdict(list)
        self.index: dict[str, dict] = {}
        self.positive: list[str] = []
        self.negative: list[str] = []
        self.steps: dict[str, list[str]] = defaultdict(list)
        self.tactics: dict[str, list[str]] = defaultdict(list)
        self.evidence: dict[str, str] = {}

    def add(self, path: str, raw: str, tag: tuple[str, str, str] | None = None) -> None:
        records = self.files[path]
        records.append(raw)
        ident = "pr-" + hashlib.sha256(
            f"{RECORD_SET}/{self.ident}/{path}/{len(records)}".encode()
        ).hexdigest()[:24]
        if ident in self.index:
            raise ValueError("Duplicate physical record ID")
        self.index[ident] = {"filepath": path, "linenumber": len(records)}
        if tag is None:
            self.negative.append(ident)
            return
        step, tactic, meaning = tag
        self.positive.append(ident)
        self.steps[step].append(ident)
        if tactic:
            self.tactics[tactic].append(ident)
        self.evidence[ident] = meaning

    def windows(self, host: str, channel: str, second: int, event_id: int,
                fields: dict, tag: tuple[str, str, str] | None = None) -> None:
        event = Element("Event")
        system = SubElement(event, "System")
        SubElement(system, "Provider", Name=PROVIDER[channel])
        SubElement(system, "EventID").text = str(event_id)
        SubElement(system, "TimeCreated", SystemTime=timestamp(second))
        SubElement(system, "Computer").text = f"{host}.example.test"
        SubElement(system, "Channel").text = channel
        details = SubElement(event, "EventData")
        for name, value in fields.items():
            SubElement(details, "Data", Name=name).text = str(value)
        self.add(f"data/{host}/windows_event_{channel}.xml",
                 tostring(event, encoding="unicode"), tag)

    def ecar(self, host: str, second: int, object_type: str, action: str, *,
             pid: int, properties: dict, ppid: int | None = None, user: str = "",
             tag: tuple[str, str, str] | None = None) -> None:
        record = {"timestamp_ms": (START + second) * 1000, "hostname": host,
                  "object": object_type, "action": action, "pid": pid,
                  "principal": user, "properties": properties}
        if ppid is not None:
            record["ppid"] = ppid
        self.add(f"data/{host}/ecar.json", json.dumps(record, separators=(",", ":")), tag)

    def syslog(self, host: str, second: int, source: str, pid: int, message: str,
               tag: tuple[str, str, str] | None = None) -> None:
        self.add(f"data/{host}/syslog.log",
                 f"<86>1 {timestamp(second)} {host} {source} {pid} - - {message}", tag)

    def zeek(self, sensor: str, kind: str, second: int, fields: dict,
             tag: tuple[str, str, str] | None = None) -> None:
        self.add(f"data/{sensor}/{kind}.json",
                 json.dumps({"ts": START + second, **fields}, separators=(",", ":")), tag)

    def write(self, output: Path) -> dict:
        root = output / "blind" / self.ident
        for relative, records in self.files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.suffix == ".xml":
                records = ['<?xml version="1.0" encoding="utf-8"?>', "<Events>", *records, "</Events>"]
            path.write_text("\n".join(records) + "\n", encoding="utf-8", newline="\n")
        save_json(root / "Label_Index.json", self.index)
        steps = {name: self.steps[name] for name in sorted(self.steps)}
        if list(steps) != [f"S{i}" for i in range(1, len(steps) + 1)]:
            raise ValueError(f"Noncontiguous steps for {self.ident}")
        save_json(output / "truth" / f"{self.ident}.json", {
            "source": RECORD_SET,
            "label_method": PROVENANCE,
            "notes": self.description,
            "positive_ids": self.positive,
            "negative_ids": self.negative,
            "evidence": self.evidence,
            "gold": {"physical_id_set": self.positive, "ta_physical_ids": self.tactics,
                     "storyline_attack_steps": steps},
        })
        return {"indexed": len(self.index), "positive": len(self.positive),
                "negative": len(self.negative), "steps": len(steps), "tactics": len(self.tactics)}


def windows_background(scene: Scene, host: str) -> None:
    for offset in range(9):
        scene.windows(host, "sysmon", 10 + offset * 17, 1, {
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "ParentImage": r"C:\Program Files\Inventory Vendor\inventory-agent.exe",
            "ProcessId": 3300 + offset,
            "ProcessGuid": f"{{d52f32a0-3d8d-4204-976a-{offset:012d}}}",
            "CommandLine": "powershell.exe -NoProfile -File inventory-status.ps1",
            "Company": "Inventory Vendor", "IntegrityLevel": "Medium",
            "User": "EXAMPLE\\ops-inventory",
        })


def linux_background(scene: Scene, host: str) -> None:
    for offset in range(8):
        second = 8 + offset * 13
        scene.syslog(host, second, "systemd", 1, "Started routine inventory timer.")
        scene.ecar(host, second + 1, "PROCESS", "CREATE", pid=8500 + offset, ppid=1,
                   user="svc-inventory", properties={"image_path": "/usr/bin/stat",
                       "parent_image_path": "/usr/lib/systemd/systemd",
                       "command_line": "stat /var/lib/inventory/status.json"})


def windows_task_and_process_access() -> Scene:
    scene = Scene("novel-n01", "Capture begins after an unauthorized job was prepared. An unfamiliar task image later opens LSASS with read access.")
    host = "win-fin-07"
    binary = r"C:\Users\Public\reports\rpt-watch.exe"
    windows_background(scene, host)
    scene.windows(host, "sysmon", 50, 11, {
        "Image": r"C:\Program Files\Report Portal\report-portal.exe",
        "TargetFilename": binary, "ProcessId": 4610,
    }, ("S1", "TA0003", "Unmanaged task executable written"))
    scene.windows(host, "security", 67, 4698, {
        "TaskName": r"\Reporting\Status Watch",
        "SubjectUserName": "svc-reporting",
        "TaskContent": (
            "<Task><Triggers><LogonTrigger/></Triggers><Actions><Exec><Command>"
            f"{binary}</Command></Exec></Actions></Task>"
        ),
    }, ("S2", "TA0003", "Unauthorized logon task created"))
    scene.windows(host, "sysmon", 75, 1, {
        "Image": binary, "ProcessId": 7724,
        "ProcessGuid": "{aab207c7-0a72-498e-a295-478b250ed154}",
        "ParentImage": r"C:\Windows\System32\taskeng.exe",
        "IntegrityLevel": "High",
    }, ("S2", "TA0003", "Same task executable launched"))
    scene.windows(host, "sysmon", 79, 10, {
        "SourceImage": binary, "SourceProcessId": 7724,
        "SourceProcessGUID": "{aab207c7-0a72-498e-a295-478b250ed154}",
        "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1010",
        "User": "EXAMPLE\\svc-reporting",
    }, ("S3", "TA0006", "Task process obtained LSASS read access"))
    scene.windows(host, "sysmon", 81, 10, {
        "SourceImage": r"C:\Program Files\Endpoint Support\health-agent.exe",
        "SourceProcessId": 2795, "TargetImage": r"C:\Windows\System32\lsass.exe",
        "GrantedAccess": "0x1000", "User": r"NT AUTHORITY\SYSTEM",
    })
    return scene


def windows_maintenance() -> Scene:
    scene = Scene("novel-n02", "A vendor upgrade includes an automatically launched signed component and local administrative inventory.")
    host = "win-build-14"
    windows_background(scene, host)
    binary = r"C:\Windows\System32\vendor-collector.exe"
    scene.windows(host, "sysmon", 61, 11, {
        "Image": r"C:\Windows\System32\msiexec.exe", "TargetFilename": binary,
        "ProcessId": 8660, "User": r"NT AUTHORITY\SYSTEM",
    })
    scene.windows(host, "system", 63, 7045, {
        "ImagePath": binary, "ServiceName": "VendorCollector", "StartType": "auto start",
        "AccountName": r"NT AUTHORITY\SYSTEM",
    })
    scene.windows(host, "sysmon", 67, 13, {
        "Image": r"C:\Windows\System32\services.exe",
        "TargetObject": r"HKLM\System\CurrentControlSet\Services\VendorCollector\Start",
        "Details": "DWORD (0x00000002)",
    })
    scene.windows(host, "sysmon", 70, 1, {
        "Image": binary, "ParentImage": r"C:\Windows\System32\services.exe",
        "ProcessId": 8692, "Company": "Vendor Collector Ltd", "Description": "Inventory collector",
        "OriginalFileName": "vendor-collector.exe", "IntegrityLevel": "System",
    })
    scene.windows(host, "sysmon", 73, 7, {
        "Image": binary, "ImageLoaded": r"C:\Windows\System32\cryptbase.dll",
        "Signed": "true", "SignatureStatus": "Valid", "Signature": "Microsoft Windows",
        "ProcessId": 8692,
    })
    return scene


def linux_integrity_and_key_state() -> Scene:
    scene = Scene("novel-n03", "The first observation is a tampered audit rule. The same brief process then reads a restricted password database and alters another account's SSH key file.")
    host = "lnx-svc-09"
    binary = "/dev/shm/render-stage"
    linux_background(scene, host)
    scene.ecar(host, 61, "FILE", "DELETE", pid=5900, user="svc-render",
               properties={"image_path": binary, "file_path": "/etc/audit/rules.d/session-auditing.rules"},
               tag=("S1", "TA0112", "Audit configuration deleted"))
    scene.syslog(host, 62, "auditd", 627, "Reload rejected: session-auditing.rules missing from input.",
                 ("S1", "TA0112", "Loss of required auditing rule reported"))
    scene.ecar(host, 63, "FILE", "READ", pid=5900, user="svc-render",
               properties={"image_path": binary, "file_path": "/etc/shadow", "bytes_read": 1254},
               tag=("S2", "TA0006", "Restricted credential records read"))
    scene.ecar(host, 70, "FILE", "APPEND", pid=5900, user="svc-render",
               properties={"image_path": binary, "file_path": "/home/archive/.ssh/authorized_keys"},
               tag=("S3", "TA0003", "Unauthorized cross-account key added"))
    scene.ecar(host, 71, "PROCESS", "TERMINATE", pid=5900, user="svc-render",
               properties={"image_path": binary},
               tag=("S3", "", "Same key-modifying process completed"))
    scene.ecar(host, 58, "FILE", "DELETE", pid=6405, user="root",
               properties={"image_path": "/usr/sbin/logrotate", "file_path": "/var/log/audit/audit.log.1"})
    scene.ecar(host, 64, "FILE", "READ", pid=6001, user="archive",
               properties={"image_path": "/usr/bin/ssh", "file_path": "/home/archive/.ssh/id_ed25519"})
    return scene


def linux_archive_and_network() -> Scene:
    scene = Scene("novel-n04", "The unauthorized transfer uses normal-looking service filenames and short local observations. The same-host approved backup runs alongside it.")
    host = "lnx-accounts-04"
    image = "/opt/ledger-tools/sync-agent"
    sensitive = "/srv/ledger/private/settlement-june.csv"
    archive = "/var/lib/ledger-tools/cache/batch-226.zip"
    linux_background(scene, host)
    scene.ecar(host, 52, "FILE", "READ", pid=8054, user="svc-ledger",
               properties={"image_path": image, "file_path": sensitive, "bytes_read": 182140},
               tag=("S1", "TA0009", "Restricted ledger collected"))
    scene.ecar(host, 60, "FILE", "CREATE", pid=8054, user="svc-ledger",
               properties={"image_path": image, "file_path": archive, "bytes_written": 122250},
               tag=("S2", "TA0009", "Same process staged an archive"))
    scene.ecar(host, 65, "FLOW", "CONNECT", pid=8054, user="svc-ledger",
               properties={"image_path": image, "src_ip": "10.20.12.14", "src_port": "52321",
                           "dst_ip": "198.51.100.52", "dst_port": "443", "direction": "OUTBOUND"},
               tag=("S3", "TA0010", "Archive writer opened external upload connection"))
    traffic = {"uid": "C-labArchive226", "id.orig_h": "10.20.12.14", "id.orig_p": 52321,
               "id.resp_h": "198.51.100.52", "id.resp_p": 443}
    scene.zeek("tap-ledger", "http", 66, {**traffic, "method": "POST", "host": "relay.example.test",
               "uri": "/archive/receiver", "status_code": 201, "request_body_len": 122250},
               ("S3", "TA0010", "Transfer of the same staged bytes completed"))
    scene.zeek("tap-ledger", "conn", 67, {**traffic, "conn_state": "SF", "orig_bytes": 122450, "resp_bytes": 402},
               ("S3", "TA0010", "Network confirms the transfer session"))
    scene.ecar(host, 53, "FILE", "READ", pid=8055, user="svc-backup",
               properties={"image_path": "/opt/approved/backup", "file_path": sensitive})
    scene.ecar(host, 62, "FILE", "CREATE", pid=8055, user="svc-backup",
               properties={"image_path": "/opt/approved/backup", "file_path": "/var/backups/june.zip"})
    scene.ecar(host, 65, "FLOW", "CONNECT", pid=8055, user="svc-backup",
               properties={"image_path": "/opt/approved/backup", "src_ip": "10.20.12.14",
                           "src_port": "52322", "dst_ip": "10.20.12.61", "dst_port": "443"})
    return scene


def zeek_split_sensor_identity() -> Scene:
    scene = Scene("novel-n05", "One endpoint made repeated callbacks. A second sensor reuses transaction identifiers for a separate routine managed connection.")
    host = "lnx-mid-02"
    linux_background(scene, host)
    for n, seconds in enumerate((32, 62, 92), start=1):
        link = {"uid": f"C-lab-link-{n}", "id.orig_h": "10.20.9.30",
                "id.orig_p": 49520 + n, "id.resp_h": "203.0.113.89", "id.resp_p": 8443}
        marker = {"protocol": "tcp", "direction": "OUTBOUND", "src_ip": link["id.orig_h"],
                  "src_port": str(link["id.orig_p"]), "dst_ip": link["id.resp_h"],
                  "dst_port": str(link["id.resp_p"]), "image_path": "/opt/camera-kit/link-worker"}
        tag = ("S1", "TA0011", "Repeated callback session from the same process")
        scene.ecar(host, seconds, "FLOW", "CONNECT", pid=6240, user="svc-camera",
                   properties=marker, tag=tag)
        scene.zeek("tap-boundary", "conn", seconds + 1, {**link, "conn_state": "SF",
                   "orig_bytes": 221, "resp_bytes": 530, "duration": 0.41}, tag)
        scene.zeek("tap-boundary", "ssl", seconds + 1, {**link, "established": True, "resumed": False,
                   "version": "TLSv12", "cert_chain_fuids": ["F-lab-repeated-leaf"]}, tag)
        scene.zeek("tap-management", "conn", seconds + 1, {**link, "id.orig_h": "10.30.8.30",
                   "id.resp_h": "10.30.8.10", "id.resp_p": 443, "conn_state": "SF",
                   "orig_bytes": 1241, "resp_bytes": 2800})
        scene.zeek("tap-management", "ssl", seconds + 1, {**link, "id.orig_h": "10.30.8.30",
                   "id.resp_h": "10.30.8.10", "id.resp_p": 443, "established": True,
                   "server_name": "manager.example.test", "cert_chain_fuids": ["F-lab-repeated-leaf"]})
    scene.zeek("tap-boundary", "x509", 33, {
        "id": "F-lab-repeated-leaf", "certificate.subject": "CN=203.0.113.89",
        "certificate.issuer": "CN=203.0.113.89", "basic_constraints.ca": False,
        "host_cert": True, "san.dns": [],
    }, ("S1", "TA0011", "Exact leaf certificate for outbound callbacks"))
    scene.zeek("tap-management", "x509", 33, {
        "id": "F-lab-repeated-leaf", "certificate.subject": "CN=manager.example.test",
        "certificate.issuer": "CN=Lab Internal CA", "host_cert": True,
        "san.dns": ["manager.example.test"],
    })
    return scene


def benign_temporal_coincidences() -> Scene:
    scene = Scene("novel-n06", "Clock proximity spans unrelated jobs and distinct endpoints. One service-account client uses stale accounts, while a different client logs into a different host.")
    linux_background(scene, "lnx-batch-10")
    linux_background(scene, "lnx-batch-11")
    for n in range(6):
        scene.syslog("lnx-batch-10", 45+n, "sshd", 7010+n,
                     f"Failed password for stale-account-{n} from 10.53.4.20 port {40600+n} ssh2")
    scene.syslog("lnx-batch-11", 53, "sshd", 9090,
                 "Accepted publickey for stale-account-0 from 10.53.4.20 port 40607 ssh2")
    scene.syslog("lnx-batch-10", 54, "sshd", 9091,
                 "Accepted publickey for stale-account-0 from 10.53.4.21 port 40608 ssh2")
    scene.syslog("lnx-batch-10", 56, "sshd", 9092,
                 "Accepted publickey for svc-rollout from 10.53.4.20 port 40609 ssh2")
    scene.ecar("lnx-batch-11", 54, "FILE", "WRITE", pid=9091, user="svc-rollout",
               properties={"image_path": "/usr/bin/ansible-playbook",
                           "file_path": "/home/svc-rollout/.ssh/authorized_keys"})
    scene.ecar("lnx-batch-10", 55, "PROCESS", "CREATE", pid=9091, ppid=1, user="svc-admin",
               properties={"image_path": "/opt/inventory/tick", "command_line": "tick --status",
                           "parent_image_path": "/usr/lib/systemd/systemd"})
    scene.zeek("tap-lab-switch", "ssl", 56, {"uid": "C-vendor-management",
               "id.orig_h": "10.53.4.11", "id.orig_p": 49220, "id.resp_h": "10.53.5.1",
               "id.resp_p": 443, "established": True, "cert_chain_fuids": ["F-vendor-leaf"],
               "server_name": "maintenance.example.test"})
    scene.zeek("tap-lab-switch", "x509", 56, {"id": "F-vendor-leaf",
               "certificate.subject": "CN=10.53.5.1", "certificate.issuer": "CN=10.53.5.1",
               "host_cert": True, "basic_constraints.ca": False, "san.dns": []})
    return scene


def build(output: Path) -> dict:
    scenes = [
        windows_task_and_process_access(), windows_maintenance(),
        linux_integrity_and_key_state(), linux_archive_and_network(),
        zeek_split_sensor_identity(), benign_temporal_coincidences(),
    ]
    counts = {scene.ident: scene.write(output) for scene in scenes}
    paths = [
        *(path for scene in scenes for path in (output / "blind" / scene.ident).rglob("*") if path.is_file()),
        *(output / "truth" / f"{scene.ident}.json" for scene in scenes),
    ]
    checksums = {path.relative_to(output).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in sorted(paths)}
    combined = hashlib.sha256(json.dumps(checksums, sort_keys=True).encode()).hexdigest()
    manifest = {"revision": RECORD_SET, "set_sha256": combined, "scenes": counts, "sha256": checksums}
    save_json(output / "frozen_manifest.json", manifest)
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_ROOT)
    result = build(parser.parse_args().output)
    print(json.dumps({key: val for key, val in result.items() if key != "sha256"}, indent=2))


if __name__ == "__main__":
    main()

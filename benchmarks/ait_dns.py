"""Freeze paired original DNS resolver logs and publisher line labels for replay."""
import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from .ait_holdout import RECORD, ARCHIVES
from .v12_holdout import RangeReader


PINS = {
    "fox": ("6068d052ebd72bdea61616bf2dd15ab403b8cea236c265e890d38906fc7a26d6",
            "75b4031178a00e70066f0b6363acec24a1b62378e2f11baf3b336d3f43ea4d3a"),
    "russellmitchell": ("3b26c8774eab02ea72c46e7c3eead9e7a3601c6f169ce83b3bd4cafd7674888b",
                        "3712f7e48ee1121a23f37d7dd14a4e729b3a86ad58ba9f365f7209dfc58cb5fe"),
}
MEMBER = "inet-firewall/logs/dnsmasq.log"


def build(root, cache):
    for cohort, (log_pin, label_pin) in PINS.items():
        files = []
        for role, digest in (("gather", log_pin), ("labels", label_pin)):
            member = role + "/" + MEMBER
            cached = cache / cohort / member
            if not cached.exists():
                reader = RangeReader("", ARCHIVES[cohort][0])
                reader.url = f"{RECORD}/files/{cohort}_no-pcaps.zip"
                with ZipFile(reader) as remote:
                    data = remote.read(member)
                cached.parent.mkdir(parents=True, exist_ok=True)
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError(f"{cohort} {role} download differs from pinned data")
                cached.write_bytes(data)
            data = cached.read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"{cohort} {role} differs from pinned data")
            files.append(data)
        lines, labels = files
        count = len(lines.splitlines())
        positives = set()
        target = set()
        for raw in labels.splitlines():
            label = json.loads(raw)
            n = label["line"]
            if not 1 <= n <= count or n in positives:
                raise ValueError("Invalid publisher offset")
            positives.add(n)
            if "dnsteal" in label["labels"]:
                target.add(n)
        name = "dns-" + cohort
        scene = root / "blind" / name
        path = "data/inet-firewall/dnsmasq.log"
        (scene / path).parent.mkdir(parents=True, exist_ok=True)
        (scene / path).write_bytes(lines)
        ids = [hashlib.sha256(f"{cohort}/dnsmasq/{i}".encode()).hexdigest()[:24] for i in range(1, count+1)]
        index = {k: {"filepath": path, "linenumber": i} for i, k in enumerate(ids, 1)}
        (scene / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")
        truth = {"positive_ids": [ids[n-1] for n in sorted(positives)],
                 "negative_ids": [k for i, k in enumerate(ids, 1) if i not in positives],
                 "steps": {"dns-exfiltration": [ids[n-1] for n in sorted(target)]}}
        (root / "truth").mkdir(exist_ok=True)
        (root / "truth" / (name + ".json")).write_text(json.dumps(truth), encoding="utf-8")
        print(name, count, len(positives), len(target))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path)
    cli.add_argument("cache", type=Path)
    args = cli.parse_args()
    build(args.root, args.cache)

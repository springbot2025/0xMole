"""Build a perturbed copy of a training scene: every host, account, domain, path and IP is renamed.

Record positions are untouched, so the original Label.json still scores the copy. Used to check that
detection does not depend on values seen in the training data.
"""
import json
import random
import re
import shutil
import sys
from pathlib import Path


def build(src: Path, dst: Path, seed: int = 7):
    random.seed(seed)
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    shutil.copy(src / "Label_Index.json", dst / "Label_Index.json")
    shutil.copy(src / "Label.json", dst / "Label.json")
    blob = "".join(p.read_text(encoding="utf-8", errors="ignore") for p in (src / "data").rglob("*") if p.is_file())
    hosts = sorted(set(re.findall(r"[A-Z]{2,4}-[A-Z]+-\d{2}(?:-[A-Z]+)?(?:\.[a-z.]+)?", blob)))
    users = sorted(set(re.findall(r"\b(?:[a-z]+\.[a-z]+)\b", blob)))
    wpaths = sorted(set(re.findall(r"C:\\(?:Users|ProgramData|Windows\\Temp)[^\"<>|*\r\n]*", blob)))
    lpaths = sorted(set(re.findall(r"/(?:opt|tmp|var/tmp|home|usr/local)/[A-Za-z0-9_./-]+", blob)))
    ips = sorted(set(re.findall(r"\b(?:10|192)\.\d+\.\d+\.\d+\b", blob)))
    domains = sorted(set(re.findall(r"\b[a-z0-9-]+\.example\.local\b", blob)))
    W = lambda n: "".join(random.choices("abcdefghijklmnopqrstuvwxyz", k=n))  # noqa: E731
    rid = lambda: f"{random.randint(10, 99)}.{random.randint(10, 99)}.{random.randint(10, 99)}.{random.randint(2, 250)}"  # noqa: E731
    m = {}
    for h in hosts:
        base = h.split(".")[0].split("-")[0]
        suffix = "." + h.split(".", 1)[1][:3] + W(3) + ".io" if "." in h else ""
        m[h] = base + f"-{W(4).upper()}-{random.randint(100, 999)}" + suffix
    for d in domains:
        m[d] = W(6) + "." + W(5) + ".internal"
    for u in users:
        m[u] = W(5) + "." + W(7)
    for p in wpaths:
        tail = re.sub(r"^.*\\", "", p)
        m[p] = "C:\\Users\\" + W(6) + "\\AppData\\Local\\Temp\\" + (W(8) + ".exe" if p.lower().endswith(".exe") else tail)
    for p in lpaths:
        m[p] = "/" + W(4) + "/" + W(3) + "/" + re.sub(r"^/[a-z]+/(?:[a-z]+/)?", "", p)
    for i in ips:
        m[i] = rid()
    keys = sorted(m, key=len, reverse=True)

    def sub(s):
        for k in keys:
            s = s.replace(k, m[k])
        return s

    n = 0
    for p in (src / "data").rglob("*"):
        if p.is_file():
            q = dst / "data" / p.relative_to(src / "data")
            q.parent.mkdir(parents=True, exist_ok=True)
            q.write_text(sub(p.read_text(encoding="utf-8", errors="ignore")), encoding="utf-8")
            n += 1
    print(json.dumps({"files": n, "hosts": len(hosts), "users": len(users), "wpaths": len(wpaths),
                      "lpaths": len(lpaths), "ips": len(ips), "sample": [hosts[:2], [m[h] for h in hosts[:2]]]}, ensure_ascii=False))


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(sys.argv[2]))

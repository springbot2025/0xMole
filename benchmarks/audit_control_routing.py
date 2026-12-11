"""Capture the published agent's evidence frames offline, without a model backend."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import monotonic


def measure(root):
    from oxmole.detection import collect, predict
    from oxmole.investigator import investigate
    from oxmole.runner import load_indexed_records

    result = {}
    for index in sorted((root / "blind").glob("*/Label_Index.json")):
        scene = index.parent.name
        labels = json.loads((root / "truth" / (scene + ".json")).read_bytes())
        positive, negative = set(labels["positive_ids"]), set(labels["negative_ids"])
        rows = collect(load_indexed_records(index, index.parent / "data"), review_context=True)
        baseline = predict([row for row in rows if not row.review_only])
        frames, visible, admissible = [], set(), set()

        class Capture:
            def review(self, _instructions, payload, **kwargs):
                packet = json.loads(payload)
                docs = packet["events"]
                mapping = {doc["id"]: rows[int(doc["id"][1:]) - 1].ident for doc in docs}
                visible.update(mapping.values())
                links = []
                for doc in docs:
                    for other in doc["links"]:
                        links.append((mapping[doc["id"]], mapping[other]))
                        admissible.add(mapping[doc["id"]])
                frames.append({"phase": packet["phase"], "ids": sorted(mapping.values()), "links": links})
                return {}

        with ThreadPoolExecutor(max_workers=1) as pool:
            reviewed, stats = investigate(rows, baseline, Capture(), monotonic() + 90, pool, True, None)
        if reviewed != baseline:
            raise AssertionError("Empty review changed a local decision")
        signals = Counter(reason for row in rows for _, _, reason in row.review_signals)
        result[scene] = {
            "collected": len(rows), "review_only": sum(row.review_only for row in rows),
            "tagged_for_review": sum(bool(row.review_signals) for row in rows), "review_reasons": signals,
            "baseline_selected": len(baseline["physical_id_set"]), "stats": stats,
            "visible_negative_ids": len(visible & negative), "visible_positive_ids": len(visible & positive),
            "citable_negative_claim_ids": len(admissible & negative),
            "citable_positive_claim_ids": len(admissible & positive),
            "frame_count": len(frames), "frames": frames,
        }
    return result


def packaged(image, root, output):
    def docker(*args):
        return subprocess.run(["docker", *args], check=True, capture_output=True, encoding="utf-8").stdout.strip()

    digest = docker("image", "inspect", image, "--format", "{{.Id}}")
    fixture = (root / "manifest.json").read_bytes()
    for name, pin in json.loads(fixture)["pins"].items():
        if sha256((root / name).read_bytes()).hexdigest() != pin:
            raise ValueError("Frozen input changed")
    container = docker("create", "--network", "none", "--entrypoint", "python", digest, "/tmp/probe.py", "--inside")
    try:
        docker("cp", str(root.resolve()), container + ":/fixture")
        docker("cp", str(Path(__file__).resolve()), container + ":/tmp/probe.py")
        results = json.loads(docker("start", "-a", container))
    finally:
        docker("rm", "-f", container)
    report = {"digest": digest, "manifest_sha256": sha256(fixture).hexdigest(), "scenes": results,
              "method": "Frozen image uses its native record loader, review_context=True, runner baseline filter "
                        "and investigator in nine-scene mode. Capture at client.review returns an empty answer, "
                        "so the report measures dispatch and local tool fallback without external inference or "
                        "model-requested followups. Links are eligible local citations, not validated findings."}
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print([(k, r["collected"], r["tagged_for_review"], r["frame_count"], r["visible_negative_ids"])
           for k, r in results.items()])


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        print(json.dumps(measure(Path("/fixture"))))
    else:
        image, fixture, out = sys.argv[1:]
        packaged(image, Path(fixture), Path(out))

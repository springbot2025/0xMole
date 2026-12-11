"""Run local analysis images against public log adapters, score outside Docker."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from time import perf_counter
from uuid import uuid4


def docker(*args: str, **kwargs):
    return subprocess.run(["docker", *args], check=True, **kwargs)


def json_file(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def truth_sets(path: Path, available: set[str]) -> tuple[set[str], set[str]]:
    labels = json_file(path)
    positive = set(labels.get("positive_ids", []))
    negative = set(labels.get("negative_ids", []))
    if positive & negative or (positive | negative) - available:
        raise ValueError(f"Label overlap or unmapped IDs in {path}")
    return positive, negative


def score(available: set[str], positive: set[str], negative: set[str], result: dict) -> dict:
    if not isinstance(result, dict) or set(result) != {"ta_physical_ids", "physical_id_set"}:
        raise ValueError("Invalid prediction fields")
    selected = set(result["physical_id_set"])
    tactics = {}
    for tactic, candidates in result["ta_physical_ids"].items():
        ids = candidates if isinstance(candidates, list) else [candidates]
        if set(ids) - available:
            raise ValueError("Unknown TA evidence ID")
        tactics[tactic] = len(ids)
    if selected - available:
        raise ValueError("Unknown physical evidence ID")
    tp = selected & positive
    fp = selected & negative
    fn = positive - selected
    unknown = selected - positive - negative
    return {
        "indexed": len(available), "positive": len(positive), "negative": len(negative),
        "selected": len(selected), "tp": len(tp), "fp": len(fp), "fn": len(fn),
        "tn": len(negative - selected), "unjudged": len(unknown),
        "recall": len(tp) / len(positive) if positive else None,
        "precision_on_labeled": len(tp) / (len(tp) + len(fp)) if negative and (tp or fp) else None,
        "fp_per_10000_negatives": 10000 * len(fp) / len(negative) if negative else None,
        "tactics": tactics,
        "evidence": {
            "tp": sorted(tp), "fp": sorted(fp), "fn": sorted(fn), "unjudged": sorted(unknown),
        },
    }


def compare(before: dict, after: dict) -> dict:
    a, b = before["evidence"], after["evidence"]
    return {
        "recovered": sorted(set(b["tp"]) - set(a["tp"])),
        "new_misses": sorted(set(a["tp"]) - set(b["tp"])),
        "removed_false_positives": sorted(set(a["fp"]) - set(b["fp"])),
        "new_false_positives": sorted(set(b["fp"]) - set(a["fp"])),
    }


def stage_inputs(blind: Path, volume: str, image: str) -> None:
    if any(path.name.casefold() == "label.json" for path in blind.rglob("*")):
        raise ValueError(f"Gold label file inside {blind}")
    if any(path.is_symlink() for path in blind.rglob("*")):
        raise ValueError(f"Unexpected symlink inside {blind}")
    with subprocess.Popen(["tar", "-cf", "-", "-C", str(blind), "."],
                          stdout=subprocess.PIPE) as archive:
        assert archive.stdout is not None
        try:
            docker("run", "--rm", "--network", "none", "-i", "-v", f"{volume}:/data",
                   "--entrypoint", "tar", image, "-xf", "-", "-C", "/data",
                   stdin=archive.stdout)
        finally:
            archive.stdout.close()
        if archive.wait() != 0:
            raise RuntimeError(f"Could not stage {blind}")


def run(image: str, volume: str, output: Path) -> float:
    output.mkdir(parents=True, exist_ok=True)
    container = f"oxmole-benchmark-{uuid4().hex[:10]}"
    try:
        start = perf_counter()
        docker("run", "--name", container, "--network", "none", "-v", f"{volume}:/data:ro",
               "-e", "DATA_PATH=/data", "-e", "ANSWER_PATH=/output", image)
        elapsed = perf_counter() - start
        docker("cp", f"{container}:/output/.", str(output))
        if (output / "done.txt").read_bytes():
            raise ValueError(f"Invalid completion marker for {image}")
        return elapsed
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True, check=False)


def evaluate(root: Path, output: Path, images: list[str]) -> dict:
    if output.exists():
        raise ValueError(f"Use a new results directory: {output}")
    blind = root / "blind"
    cases = {}
    for index_path in sorted(blind.glob("*/Label_Index.json")):
        scene = index_path.parent.name
        available = set(json_file(index_path))
        truth = root / "truth" / f"{scene}.json"
        positive, negative = truth_sets(truth, available)
        cases[scene] = available, positive, negative
    if not cases:
        raise ValueError(f"No blind scenes in {root}")
    output.mkdir(parents=True)
    volume = f"oxmole-public-{uuid4().hex[:10]}"
    docker("volume", "create", volume, stdout=subprocess.DEVNULL)
    by_model = {}
    try:
        stage_inputs(blind, volume, images[0])
        for image in images:
            name = image.rsplit(":", 1)[-1].replace("/", "-")
            model_output = output / name
            elapsed = run(image, volume, model_output)
            image_id = docker("image", "inspect", image, "--format", "{{.Id}}",
                              stdout=subprocess.PIPE, text=True).stdout.strip()
            by_model[image] = {
                "image_id": image_id, "seconds": round(elapsed, 2),
                "cases": {
                    scene: score(*sets, json_file(model_output / scene / "predict.json"))
                    for scene, sets in cases.items()
                },
            }
    finally:
        subprocess.run(["docker", "volume", "rm", volume], capture_output=True, check=False)
    reference = by_model[images[0]]["cases"]
    return {
        "dataset": root.name, "models": by_model,
        "changes_from_first_image": {
            image: {scene: compare(reference[scene], outcome)
                    for scene, outcome in by_model[image]["cases"].items()}
            for image in images[1:]
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--image", action="append", dest="images")
    args = parser.parse_args()
    images = args.images or ["0xmole:local"]
    results = evaluate(args.dataset, args.output, images)
    (args.output / "metrics.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    for image, result in results["models"].items():
        for scene, item in result["cases"].items():
            print(image, scene, " ".join(f"{k}={item[k]}" for k in
                                         ("indexed", "positive", "negative", "tp", "fp", "fn",
                                          "unjudged")), flush=True)


if __name__ == "__main__":
    main()

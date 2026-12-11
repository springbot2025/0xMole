"""Replay a packaged agent on public fixtures using its actual multi-scene entry point."""

import argparse
import json
import os
from pathlib import Path
import subprocess
from time import monotonic
from uuid import uuid4

from evaluate import docker, json_file, score, stage_inputs, truth_sets


def replay(image, roots, output, live):
    cases = {}
    for root in roots:
        for index in sorted((root / "blind").glob("*/Label_Index.json")):
            name = index.parent.name
            if name in cases:
                raise ValueError(f"Duplicate scene: {name}")
            cases[name] = (root, index)
    if not cases:
        raise ValueError("Empty benchmark")
    output.mkdir(parents=True, exist_ok=False)
    token = uuid4().hex[:12]
    volume, job = "dc-replay-" + token, "dc-job-" + token
    runner = ["--network", "none"]
    if live:
        variables = ("OPENAI_BASE_URL", "OPENAI_API_KEY", "OPENAI_MODEL")
        if not all(os.environ.get(v) for v in variables):
            raise ValueError("Model environment is incomplete")
        runner = [switch for v in variables for switch in ("-e", v)]
    docker("volume", "create", volume, stdout=subprocess.DEVNULL)
    try:
        for root in roots:
            stage_inputs(root / "blind", volume, image)
        start = monotonic()
        process = docker("run", "--name", job, *runner, "-v", volume + ":/data:ro", "-e",
                         "DATA_PATH=/data", "-e", "ANSWER_PATH=/out", image,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
        elapsed = monotonic() - start
        docker("cp", job + ":/out/.", str(output))
        if (output / "done.txt").read_bytes() or len(list(output.glob("*/predict.json"))) != len(cases):
            raise ValueError("Incomplete runner output")
        (output / "runner.log").write_text(process.stdout, encoding="utf-8")
        transport = next((json.loads(line.split("review_summary=", 1)[1]) for line in process.stdout.splitlines()
                          if "[runner] review_summary=" in line), {})
        if live and ("review=on" not in process.stdout or not transport):
            raise RuntimeError("Requested model was unavailable")
        results = {}
        for name, (root, index) in cases.items():
            available = set(json_file(index))
            truth = root / "truth" / (name + ".json")
            values = score(available, *truth_sets(truth, available), json_file(output / name / "predict.json"))
            results[name] = {k: v for k, v in values.items() if k != "evidence"}
        report = {"image": image, "digest": docker("image", "inspect", image, "--format", "{{.Id}}",
                  capture_output=True, text=True).stdout.strip(), "live": live, "seconds": round(elapsed, 2),
                  "transport": transport, "scenes": results}
        (output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print([(k, v["tp"], v["fp"], v["fn"]) for k, v in results.items()], flush=True)
        print("elapsed", report["seconds"], "transport", transport, flush=True)
    finally:
        subprocess.run(["docker", "rm", "-f", job], capture_output=True)
        subprocess.run(["docker", "volume", "rm", volume], capture_output=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("output", type=Path)
    parser.add_argument("datasets", nargs="+", type=Path)
    parser.add_argument("--live", action="store_true", help="Allow model requests for the specified public logs")
    args = parser.parse_args()
    replay(args.image, args.datasets, args.output, args.live)

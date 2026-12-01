"""Invoke the real Zircolite CLI; report an explicit fallback when it is absent."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

from ...domain import Event


# The bundled SQL predicates use these normalized columns. Python correlation
# keeps the full event; Zircolite only returns the physical evidence ID.
RULE_FIELDS = ("EventID", "SourceType", "Image", "CommandLine", "ParentImage",
               "TargetImage", "GrantedAccess")


def run_zircolite(
    events: list[Event], work_dir: Path, command: list[str] | None = None, timeout: int = 30,
) -> tuple[list[dict], dict]:
    if command is None:
        configured = os.environ.get("ZIRCOLITE_CMD", "")
        if configured:
            command = shlex.split(configured)
        else:
            executable = shutil.which("zircolite") or shutil.which("Zircolite")
            command = [executable] if executable else []
        if not command:
            local_tools = Path(__file__).resolve().parents[4] / "demo" / ".tools"
            local_python = local_tools / "zircolite-venv" / "bin" / "python"
            local_script = local_tools / "zircolite" / "zircolite.py"
            if local_python.is_file() and local_script.is_file():
                command = [str(local_python), str(local_script)]
    if not command:
        return [], {"status": "unavailable", "engine": "zircolite",
                    "reason": "Zircolite not installed; set ZIRCOLITE_CMD to its CLI command"}
    work_dir = Path(work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    input_file = work_dir / "zircolite-input.jsonl"
    output_file = work_dir / "zircolite-detections.json"
    rules = Path(__file__).resolve().parent / "rules" / "demo_zircolite.json"
    # Zircolite strips underscores from field names; keep the private ID key alphanumeric.
    with input_file.open("w", encoding="utf-8") as stream:
        for event in events:
            row = {key: event.raw[key] for key in RULE_FIELDS
                   if key in event.raw and isinstance(event.raw[key], (str, int, float, bool, type(None)))}
            row["molephysicalid"] = event.physical_id
            stream.write(json.dumps(row) + "\n")
    # Never reuse an old detection file after an unsuccessful external run.
    output_file.unlink(missing_ok=True)
    invocation = [*command, "--events", str(input_file), "--jsononly", "--ruleset", str(rules),
                  "--outfile", str(output_file), "--no-event-filter", "--quiet"]
    try:
        completed = subprocess.run(invocation, cwd=work_dir, capture_output=True, text=True,
                                   timeout=timeout, check=False)
        if completed.returncode:
            raise ValueError(f"Zircolite exited with status {completed.returncode}: "
                             f"{(completed.stderr or completed.stdout)[-600:]}")
        results = json.loads(output_file.read_text(encoding="utf-8"))
        if not isinstance(results, list):
            raise ValueError("Zircolite detection output is not a JSON array")
        hits = []
        for result in results:
            if not isinstance(result, dict) or not isinstance(result.get("matches"), list):
                raise ValueError("invalid Zircolite rule result")
            rule_id = result.get("id", "")
            title = result.get("title", "")
            level = result.get("rule_level", "unknown")
            tags = result.get("tags", [])
            tactics = ["TA0002"] if "attack.execution" in tags else []
            for match in result["matches"]:
                physical_id = match.get("molephysicalid") if isinstance(match, dict) else None
                hits.append({"physical_id": physical_id, "rule_id": rule_id,
                             "title": title, "level": level, "tactics": tactics})
        return hits, {"status": "used", "engine": "zircolite", "hits": len(hits),
                      "ruleset": str(rules), "reason": "real Zircolite CLI completed successfully"}
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return [], {"status": "failed", "engine": "zircolite", "reason": str(error)}

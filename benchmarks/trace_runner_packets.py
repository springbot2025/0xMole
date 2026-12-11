"""Run the usual multi-scene runner and record physical IDs in answered model packets."""

import hashlib
import json
from pathlib import Path
from threading import Lock, local

from oxmole import runner


load_records, collect, investigate = runner.load_indexed_records, runner.collect, runner.investigate
scene_context = local()
scene_by_rows = {}
frames = {}
lock = Lock()


def load(index_path, data_dir):
    scene_context.name = index_path.parent.name
    return load_records(index_path, data_dir)


def collect_with_scene(records, **kwargs):
    rows = collect(records, **kwargs)
    scene_by_rows[id(rows)] = scene_context.name
    return rows


def trace(rows, baseline, client, *args, **kwargs):
    scene = scene_by_rows.pop(id(rows))

    class ObservedClient:
        def review(self, prompt, payload, **options):
            response = client.review(prompt, payload, **options)
            packet = json.loads(payload)
            records = []
            for event in packet["events"]:
                row = rows[int(event["id"][1:]) - 1]
                records.append({"id": row.ident, "source": row.source,
                                "role": event.get("context", {}).get("role", ""),
                                "observation": event.get("context", {}).get("observation", ""),
                                "linked_ids": [rows[int(x[1:])-1].ident for x in event["links"]],
                                "account_context": {rows[int(alias[1:])-1].ident: relation
                                                    for alias, relation in event.get("account_context", {}).items()}})
            with lock:
                frames.setdefault(scene, []).append({"phase": packet["phase"],
                    "payload_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
                    "valid_model_response": isinstance(response, dict), "events": records})
            return response

    return investigate(rows, baseline, ObservedClient(), *args, **kwargs)


if __name__ == "__main__":
    runner.load_indexed_records, runner.collect, runner.investigate = load, collect_with_scene, trace
    code = runner.main()
    path = Path(runner.ANSWER_PATH) / "model-packets.json"
    path.write_text(json.dumps(frames, indent=2), encoding="utf-8")
    raise SystemExit(code)

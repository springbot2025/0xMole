"""Ablation: fixed-rule seeds vs scenario-relative rarity seeds, scored against labels outside the pipeline."""
import json
import os
import sys
from collections import Counter
from pathlib import Path
from time import monotonic

sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario, event_review_summary  # noqa: E402
from submission_agent.detection import analyze  # noqa: E402
from submission_agent.adapters.zircolite import run_zircolite  # noqa: E402

CONFIGS = {"baseline": {}, "rarity": {"rarity": True}, "rarity_only": {"rarity": True, "fixed_rules": False}}
out = Path(os.environ.get("DUMP_PATH", "/tmp/ablation"))
out.mkdir(parents=True, exist_ok=True)
scenes = sys.argv[1:] or ["2024-05-30-apt28", "apt29-adfs", "uat4356"]
for scene in scenes:
    started = monotonic()
    events = load_scenario(Path("/data") / scene)
    hits, _ = run_zircolite(events, Path("/tmp") / scene, timeout=300)
    print(f"\n### {scene}: {len(events)} records, {len(hits)} hits, loaded {monotonic()-started:.0f}s", file=sys.stderr)
    for name, kw in CONFIGS.items():
        t = monotonic()
        a = analyze(events, hits, **kw)
        cands = a["candidates"]
        by_pid = {c["physical_id"]: c for c in cands}
        payload = {"scene": scene, "config": name, "candidates": [
            {"physical_id": c["physical_id"], "score": c["score"], "selected": c["selected"], "reasons": c["reasons"],
             "tactics": c["tactics"], "source": c["source"]} for c in cands],
            "prediction": a["prediction"]}
        (out / f"{scene}.{name}.json").write_text(json.dumps(payload, ensure_ascii=False))
        src = Counter(c["source"] for c in cands)
        print(f"  [{name:12s}] cands={len(cands)} pred={len(a['prediction']['physical_id_set'])} sources={dict(src)} "
              f"elapsed={monotonic()-t:.0f}s", file=sys.stderr, flush=True)
        del a
    del events

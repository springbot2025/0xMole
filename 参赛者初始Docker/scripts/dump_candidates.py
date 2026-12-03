"""Dump per-scene candidate pools for offline model comparison.

Runs inside the contest image (HEAD source mounted over /opt/contest/submission_agent).
Writes one JSON per scene: candidates with bounded summaries, Zircolite hits, and
the local prediction. Labels are never read here.
"""
import json
import os
import sys
from pathlib import Path
from time import monotonic

sys.path.insert(0, "/opt/contest")
from submission_agent.data_pipeline import load_scenario, event_review_summary  # noqa: E402
from submission_agent.detection import analyze  # noqa: E402
from submission_agent.adapters.zircolite import run_zircolite  # noqa: E402
from submission_agent.submission.answers import _discover_scenarios  # noqa: E402

out = Path(os.environ["DUMP_PATH"])
out.mkdir(parents=True, exist_ok=True)
for name, index, _ in _discover_scenarios(Path(os.environ["DATA_PATH"])):
    started = monotonic()
    events = load_scenario(index.parent)
    hits, engine = run_zircolite(events, Path("/tmp") / name, timeout=300)
    analysis = analyze(events, hits)
    by_id = {e.physical_id: e for e in events}
    hit_by_id = {}
    for h in hits:
        hit_by_id.setdefault(h.get("physical_id") or h.get("molephysicalid"), []).append(
            {k: v for k, v in h.items() if k in ("title", "rule_title", "id", "rule_id", "level", "severity", "name")})
    cands = []
    for c in sorted(analysis["candidates"], key=lambda c: -c["score"]):
        pid = c["physical_id"]
        ev = by_id.get(pid)
        cands.append({
            "candidate_id": c["candidate_id"], "physical_id": pid, "score": round(c["score"], 3),
            "tactics": c["tactics"], "reasons": c["reasons"][:3], "selected": c.get("selected", False),
            "action_id": c["action_id"], "evidence_ids": list(c["evidence_ids"])[:5],
            "summary": event_review_summary(ev) if ev else "",
            "context": [event_review_summary(by_id[o]) for o in c["evidence_ids"] if o != pid and o in by_id][:1],
            "zircolite": hit_by_id.get(pid, []),
        })
    # Zircolite hits that produced no Python candidate: these are the pool the model would see on blind data.
    cand_ids = {c["physical_id"] for c in cands}
    extra = []
    for pid, rules in sorted(hit_by_id.items()):
        if pid in cand_ids or pid not in by_id:
            continue
        extra.append({"physical_id": pid, "zircolite": rules, "summary": event_review_summary(by_id[pid])})
    payload = {"scene": name, "records": len(events), "zircolite_hits": len(hits), "candidates": cands,
               "zircolite_only": extra, "local_prediction": analysis["prediction"],
               "elapsed": round(monotonic() - started, 2)}
    (out / f"{name}.json").write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    print(f"[dump] {name}: records={len(events)} hits={len(hits)} candidates={len(cands)} "
          f"zircolite_only={len(extra)} local_pred={len(analysis['prediction']['physical_id_set'])} "
          f"{payload['elapsed']}s", file=sys.stderr, flush=True)
    del events

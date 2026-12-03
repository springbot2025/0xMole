"""Apply structured candidate reviews before final selection."""
from copy import deepcopy

from ..data_pipeline import event_review_summary
from ..scoring import HIGH_CONFIDENCE, select_candidates

# A model "support" only enters the prediction when local evidence reaches this level. Local
# scores are good at ruling out noise (updaters, lsass access by AV); the model is good at
# seeing through disguised tooling that local rules score low. Both must agree.
MODEL_SUPPORT_MINIMUM = 0.70
VETO_MAXIMUM = 0.80


def apply_reviews(analysis: dict, reviews: list[dict]) -> dict:
    """Apply validated reviews and preserve independently corroborated mandatory evidence."""
    result = deepcopy(analysis)
    candidates = {c["candidate_id"]: c for c in result["candidates"]}
    for review in reviews:
        c = candidates[review["candidate_id"]]
        c["review"] = review
        if c["score"] < HIGH_CONFIDENCE:
            # The model may veto medium-confidence records but not well-corroborated ones.
            c["review_excluded"] = review["decision"] == "exclude" and c["score"] < VETO_MAXIMUM
            if review["decision"] == "support":
                c["tactics"] = sorted(set(c["tactics"] + review["tactics"]))
                c["model_support"] = True
    selection = analysis["selection"]
    result["prediction"], result["selection"] = select_candidates(result["candidates"],
        threshold=selection["thresholds"]["minimum_evidence"], coverage=selection["coverage"],
        model_minimum=MODEL_SUPPORT_MINIMUM)
    return result


def scenario_context(events, analysis, limit=8):
    """Summarise the strongest established facts so the model judges relevance to one chain, not plausibility."""
    event_by_id = {e.physical_id: e for e in events}
    ranked = sorted(analysis["candidates"], key=lambda c: (-c["score"], c["physical_id"]))
    confirmed = [c for c in ranked if c["score"] >= HIGH_CONFIDENCE][:limit]
    # Without confirmed facts the context stays empty: the model then judges each record on its own
    # correlation facts instead of over-trusting a weak guess as "the chain".
    if not confirmed:
        return ""
    lines = []
    for c in confirmed:
        e = event_by_id.get(c["physical_id"])
        where = f"{e.hostname}" if e is not None and e.hostname else ""
        lines.append(f"- confirmed [{where}]: {c['reasons'][0] if c['reasons'] else ''}; {(e.raw.get('Image') or e.raw.get('CommandLine') or '')[:80] if e is not None else ''}")
    return "\n".join(lines)


def review_candidates(events, analysis, batch_size=10, pool_size=30):
    """Build model batches from the top of the pool plus rarity seeds the local rules did not promote.

    Each entry carries the correlation facts the pipeline established (reasons, linked evidence,
    Sigma titles) so the model judges a chain, not an isolated line.
    """
    threshold = analysis["selection"]["thresholds"]["minimum_evidence"]
    candidates = [c for c in analysis["candidates"] if c["score"] < HIGH_CONFIDENCE]
    if not candidates:
        return []
    wanted = {pid for c in candidates for pid in c["evidence_ids"]}
    event_by_id = {}
    for event in events:
        if event.physical_id in wanted:
            event_by_id[event.physical_id] = event
            wanted.remove(event.physical_id)
            if not wanted:
                break
    # Highest local score first; cross-source links break ties because the model can verify them.
    def priority(c):
        pid = c["physical_id"]
        cross = False
        source = event_by_id[pid].raw.get("SourceType") if pid in event_by_id else None
        for other in c["evidence_ids"]:
            if other != pid and other in event_by_id and event_by_id[other].raw.get("SourceType") != source:
                cross = True
                break
        return (-c["score"], not cross, pid)
    candidates.sort(key=priority)
    batch = []
    for c in candidates[:pool_size]:
        pid = c["physical_id"]
        entry = {"candidate_id": c["candidate_id"], "physical_id": pid, "evidence_ids": [pid],
                 "tactics": c["tactics"], "local_reasons": c["reasons"][:3]}
        if pid in event_by_id:
            entry["summary"] = event_review_summary(event_by_id[pid])
        source = event_by_id[pid].raw.get("SourceType") if pid in event_by_id else None
        others = [o for o in c["evidence_ids"] if o != pid and o in event_by_id]
        # One corroborating record per candidate keeps the batch within budget; prefer another source.
        linked = sorted(others, key=lambda o: event_by_id[o].raw.get("SourceType") == source)[:1]
        for other in linked:
            entry["linked_evidence"] = {"physical_id": other, "summary": event_review_summary(event_by_id[other])}
            entry["evidence_ids"].append(other)
        batch.append(entry)
    # Return list of batches; the session sends them one at a time.
    return [batch[i:i + batch_size] for i in range(0, len(batch), batch_size)]


def attach_rarity_seeds(events, analysis):
    """Merge scenario-relative rarity seeds into the candidate pool as low-confidence entries."""
    from ..correlation import EvidenceIndex
    from ..detection.rarity import rarity_seeds

    existing = {c["physical_id"]: c for c in analysis["candidates"]}
    event_by_id = {e.physical_id: e for e in events}
    added = 0
    for pid, marks in rarity_seeds(events, EvidenceIndex(events)).items():
        event = event_by_id[pid]
        best = max(marks, key=lambda m: m[0])
        if pid in existing:
            c = existing[pid]
            if "rarity" not in c.get("sources", ()) and best[0] > c["score"]:
                c["score"] = max(c["score"], min(best[0], 0.74))
                c["reasons"].append(best[1])
            continue
        analysis["candidates"].append({
            "candidate_id": pid, "physical_id": pid, "score": min(best[0], 0.74), "source": "rarity",
            "tactics": sorted({t for _, _, t in marks if t}), "evidence_ids": [pid],
            "reasons": [m[1] for m in marks][:3], "action_id": f"rarity:{event.hostname}:{pid}",
            "evidence_location": (event.filepath, event.linenumber), "cross_source": False,
            "selected": False, "review_excluded": False, "model_support": False,
        })
        added += 1
    analysis["candidates"].sort(key=lambda c: c["physical_id"])
    return added

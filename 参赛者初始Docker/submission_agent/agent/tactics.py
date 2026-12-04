"""Ask the model which ATT&CK tactics confirmed evidence demonstrates; never changes the ID set."""

from copy import deepcopy
from time import monotonic

from ..data_pipeline import event_review_summary
from ..scoring import select_candidates
from .reviewer import REQUEST_SECONDS

TACTIC_BATCH = 8
MAX_NEW_TACTICS_PER_RECORD = 2


def tactic_batch(events, analysis, limit=TACTIC_BATCH):
    """Pick selected evidence, one record per action first, preferring records without tactics."""
    selected = [c for c in analysis["candidates"] if c.get("selected")]
    if not selected:
        return []
    ranked = sorted(selected, key=lambda c: (bool(c["tactics"]), -c["score"], c["physical_id"]))
    picked, actions = [], set()
    for c in ranked:
        if c["action_id"] not in actions:
            actions.add(c["action_id"])
            picked.append(c)
    # Repeated runs of one action may serve different tactics, so fill spare slots with them.
    picked.extend(c for c in ranked if c not in picked)
    picked = picked[:limit]
    wanted = {c["physical_id"] for c in picked}
    event_by_id = {e.physical_id: e for e in events if e.physical_id in wanted}
    return [{"candidate_id": c["candidate_id"], "physical_id": c["physical_id"], "evidence_ids": [c["physical_id"]],
             "tactics": c["tactics"], "reasons": c["reasons"][:2],
             "summary": event_review_summary(event_by_id[c["physical_id"]])}
            for c in picked if c["physical_id"] in event_by_id]


def label_tactics(events, analysis, reviewer, mode, *, scene=None, deadline=None, remaining_scenes=0):
    """Run one tactic-labeling request when budget and time allow."""
    if mode == "off" or (mode == "live" and reviewer.disabled_reason):
        return [], None
    if deadline is not None and monotonic() + REQUEST_SECONDS > deadline:
        return [], None
    if mode == "live" and not reviewer.can_review_extra(remaining_scenes):
        return [], None
    batch = tactic_batch(events, analysis)
    if not batch:
        return [], None
    decisions, info = reviewer.review(batch, mode, deadline=deadline, max_attempts=1,
                                      remaining_scenes=remaining_scenes, retry_invalid=False,
                                      scene=scene, task="tactics")
    return decisions, dict(info, candidate_count=len(batch))


def apply_tactic_labels(analysis: dict, reviews: list[dict]) -> tuple[dict, int]:
    """Add model tactics to selected evidence; model-only tactics rank after local evidence."""
    result = deepcopy(analysis)
    candidates = {c["candidate_id"]: c for c in result["candidates"]}
    added = 0
    for review in reviews:
        c = candidates.get(review["candidate_id"])
        if review["decision"] != "support" or c is None or not c.get("selected"):
            continue
        new = [t for t in review["tactics"] if t not in c["tactics"]][:MAX_NEW_TACTICS_PER_RECORD]
        if not new:
            continue
        added += len(new)
        c["tactics"] = sorted(set(c["tactics"]) | set(new))
        c["unlinked_review_tactics"] = sorted(set(c.get("unlinked_review_tactics", ())) | set(new))
        c["tactic_review"] = review
    if added:
        selection = result["selection"]
        result["prediction"], result["selection"] = select_candidates(
            result["candidates"], threshold=selection["thresholds"]["minimum_evidence"],
            coverage=selection["coverage"])
    return result, added

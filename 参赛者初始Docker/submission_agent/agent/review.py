"""Apply structured candidate reviews before final selection."""

from copy import deepcopy

from ..data_pipeline import event_review_summary
from ..scoring import HIGH_CONFIDENCE, select_candidates


def apply_reviews(analysis: dict, reviews: list[dict]) -> dict:
    """Apply validated reviews and preserve independently corroborated mandatory evidence."""
    result = deepcopy(analysis)
    candidates = {c["candidate_id"]: c for c in result["candidates"]}
    for review in reviews:
        c = candidates[review["candidate_id"]]
        c["review"] = review
        if c["score"] < HIGH_CONFIDENCE:
            c["review_excluded"] = review["decision"] == "exclude"
            if review["decision"] == "support":
                c["tactics"] = sorted(set(c["tactics"] + review["tactics"]))
    selection = analysis["selection"]
    result["prediction"], result["selection"] = select_candidates(result["candidates"],
        threshold=selection["thresholds"]["minimum_evidence"], coverage=selection["coverage"])
    return result


def review_candidates(events, analysis):
    """Prioritize unclassified evidence corroborated by a different log source."""
    threshold = analysis["selection"]["thresholds"]["minimum_evidence"]
    candidates = [c for c in analysis["candidates"] if threshold <= c["score"] < HIGH_CONFIDENCE]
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

    linked = {}
    prioritized = set()
    for c in candidates:
        pid = c["physical_id"]
        source = event_by_id[pid].raw.get("SourceType")
        for other in c["evidence_ids"]:
            if other == pid or other not in event_by_id:
                continue
            linked.setdefault(pid, other)
            other_source = event_by_id[other].raw.get("SourceType")
            if source and other_source and source != other_source:
                linked[pid] = other
                if not c["tactics"]:
                    prioritized.add(pid)
                break

    candidates.sort(key=lambda c: (c["physical_id"] not in prioritized, not c["selected"],
                                   -c["score"], c["physical_id"]))
    # One corroborating record per candidate keeps the full batch within the prompt budget.
    batch = []
    for c in candidates[:6]:
        pid = c["physical_id"]
        entry = {
            "candidate_id": c["candidate_id"], "physical_id": pid, "evidence_ids": [pid],
            "tactics": c["tactics"], "reasons": c["reasons"][:2], "summary": event_review_summary(event_by_id[pid]),
        }
        if other := linked.get(pid):
            entry["context"] = {"physical_id": other, "summary": event_review_summary(event_by_id[other])}
            entry["evidence_ids"].append(other)
        batch.append(entry)
    return batch

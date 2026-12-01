"""Apply structured candidate reviews before final selection."""

from copy import deepcopy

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

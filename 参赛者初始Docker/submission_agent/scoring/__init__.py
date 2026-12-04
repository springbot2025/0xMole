"""Select evidence and rank tactics from detection candidates."""

from collections import defaultdict
from copy import deepcopy

HIGH_CONFIDENCE = 0.90
MINIMUM_EVIDENCE = 0.75
CORRELATION_SECONDS = 600


def effective_votes(candidate):
    """Address rarity is context only, never independent evidence (including legacy input)."""
    return set(candidate.get("votes") or ()) - {"net_rarity"}


def _tactic_rank(candidate):
    return (-candidate["score"], not candidate.get("cross_source", False),
            candidate.get("evidence_location", ()), candidate["physical_id"])


def select_candidates(candidates, *, threshold, coverage, model_minimum=None):
    ranked = sorted(candidates, key=lambda c: (-c["score"], c["physical_id"]))
    mandatory = [c for c in ranked if c["score"] >= HIGH_CONFIDENCE and not c.get("review_excluded")]
    selected = {c["physical_id"] for c in mandatory}
    covered = {c["action_id"] for c in mandatory}
    additional = []
    tactic_candidates = defaultdict(list)
    supplements = []
    for c in ranked:
        if c.get("review_excluded"):
            continue
        pid = c["physical_id"]
        promoted = model_minimum is not None and c.get("model_support") and (
            c["score"] >= model_minimum or c.get("confidence", 0) >= model_minimum)
        if not (promoted or pid in selected or c["score"] >= threshold):
            review = c.get("review") or {}
            if (c.get("source") == "votes" and c.get("model_support") and effective_votes(c)
                    and review.get("decision") == "support"):
                supplements.append(c)
            continue
        if pid not in selected and (not coverage or c["action_id"] not in covered):
            selected.add(pid)
            covered.add(c["action_id"])
            additional.append(pid)
        for tactic in c["tactics"]:
            tactic_candidates[tactic].append(c)
    tactics = {tactic: [c["physical_id"] for c in sorted(evidence, key=_tactic_rank)[:3]]
               for tactic, evidence in sorted(tactic_candidates.items())}
    # Model-only votes supplement the existing selection without displacing its top three.
    for c in supplements:
        pid = c["physical_id"]
        selected.add(pid)
        covered.add(c["action_id"])
        additional.append(pid)
        rarity_tactics = c.get("rarity_tactics", c["tactics"] if c["votes"] == ["rarity"] else ())
        review_tactics = c["review"].get("tactics") or rarity_tactics
        for tactic in sorted(set(review_tactics)):
            tactics.setdefault(tactic, []).append(pid)
    for c in candidates:
        c["selected"] = c["physical_id"] in selected
    return {"ta_physical_ids": tactics, "physical_id_set": sorted(selected)}, {
        "mandatory_ids": sorted(c["physical_id"] for c in mandatory), "greedy_ids": additional,
        "rejected_ids": sorted(c["physical_id"] for c in candidates if not c["selected"]),
        "covered_action_ids": sorted(covered),
        "thresholds": {"high_confidence": HIGH_CONFIDENCE, "minimum_evidence": threshold,
                       "correlation_seconds": CORRELATION_SECONDS},
        "coverage": coverage,
    }


def reselect(analysis: dict, *, threshold=MINIMUM_EVIDENCE, coverage=True) -> dict:
    result = deepcopy(analysis)
    result["prediction"], result["selection"] = select_candidates(result["candidates"], threshold=threshold, coverage=coverage)
    return result

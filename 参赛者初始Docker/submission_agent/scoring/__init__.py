"""Select evidence and rank tactics from detection candidates."""

from collections import defaultdict
from copy import deepcopy

HIGH_CONFIDENCE = 0.90
MINIMUM_EVIDENCE = 0.75
CORRELATION_SECONDS = 600


def _tactic_rank(candidate):
    return (-candidate["score"], not candidate.get("cross_source", False),
            candidate.get("evidence_location", ()), candidate["physical_id"])


def select_candidates(candidates, *, threshold, coverage):
    ranked = sorted(candidates, key=lambda c: (-c["score"], c["physical_id"]))
    mandatory = [c for c in ranked if c["score"] >= HIGH_CONFIDENCE]
    selected = {c["physical_id"] for c in mandatory}
    covered = {c["action_id"] for c in mandatory}
    additional = []
    tactic_candidates = defaultdict(list)
    for c in ranked:
        pid = c["physical_id"]
        eligible = pid in selected or (c["score"] >= threshold and not c.get("review_excluded"))
        if not eligible:
            continue
        if pid not in selected and (not coverage or c["action_id"] not in covered):
            selected.add(pid)
            covered.add(c["action_id"])
            additional.append(pid)
        for tactic in c["tactics"]:
            tactic_candidates[tactic].append(c)
    for c in candidates:
        c["selected"] = c["physical_id"] in selected
    tactics = {}
    for tactic, evidence in sorted(tactic_candidates.items()):
        diverse, repeated, model_only = {}, [], []
        for candidate in sorted(evidence, key=_tactic_rank):
            action = candidate["action_id"]
            if tactic in candidate.get("unlinked_review_tactics", ()):
                model_only.append(candidate["physical_id"])
            elif action in diverse:
                repeated.append(candidate["physical_id"])
            else:
                diverse[action] = candidate["physical_id"]
        tactics[tactic] = (list(diverse.values()) + repeated + model_only)[:3]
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

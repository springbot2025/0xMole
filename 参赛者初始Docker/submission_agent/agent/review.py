"""Apply structured candidate reviews before final selection."""
from collections import Counter
from copy import deepcopy

from ..correlation import EvidenceIndex, image
from ..data_pipeline import event_review_summary
from ..detection.rarity import process_pair, rarity_seeds
from ..detection.sources import sigma_votes
from ..scoring import HIGH_CONFIDENCE, MINIMUM_EVIDENCE, effective_votes, select_candidates

MODEL_SUPPORT_MINIMUM = 0.70
REVIEW_POOL_SIZE = 150
REVIEW_BATCH_SIZE = 10
_UNIX_USER_DIRS = ("/home/", "/root/", "/tmp/", "/var/tmp/")
_USER_DIRS = ("users/", "appdata/", "programdata/", "downloads/", "desktop/", "temp/")


def apply_reviews(analysis: dict, reviews: list[dict]) -> dict:
    """Apply validated reviews and preserve independently corroborated mandatory evidence."""
    result = deepcopy(analysis)
    candidates = {c["candidate_id"]: c for c in result["candidates"]}
    for review in reviews:
        c = candidates[review["candidate_id"]]
        c["review"] = review
        c["review_excluded"] = c.get("source") == "votes" and review["decision"] == "exclude"
        c["model_support"] = c["score"] < HIGH_CONFIDENCE and review["decision"] == "support"
        if c["model_support"]:
            c["tactics"] = sorted(set(c["tactics"] + review["tactics"]))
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


def _in_user_dir(event):
    if event is None or event.event_type != "process":
        return False
    path = image(event.raw.get("Image"))
    if path.startswith(_UNIX_USER_DIRS):
        return True
    if len(path) > 2 and path[1:3] == ":/":
        path = path[3:]
    return path.lstrip("/").startswith(_USER_DIRS)


def has_review_evidence(candidate):
    """Address rarity needs an independent vote or existing structural evidence to be reviewed."""
    if effective_votes(candidate):
        return True
    return bool(candidate.get("net_rarity")) and (
        candidate["score"] >= MINIMUM_EVIDENCE
        or any(pid != candidate["physical_id"] for pid in candidate.get("evidence_ids", ())))


def rank_review_candidates(events, analysis):
    """Return (candidate, pair count, user-dir flag) rows in submission order."""
    candidates = [c for c in analysis["candidates"] if c["score"] < HIGH_CONFIDENCE and has_review_evidence(c)]
    if not candidates:
        return []
    wanted = {c["physical_id"] for c in candidates}
    counts, by_candidate = Counter(), {}
    for event in events:
        pair = process_pair(event)
        if pair:
            counts[pair] += 1
        if event.physical_id in wanted:
            by_candidate[event.physical_id] = (pair, _in_user_dir(event))

    def priority(row):
        c, pair_count, in_user_dir = row
        return (-len(c["votes"]), pair_count or 0, 0 if in_user_dir else 1, -c["score"], c["physical_id"])

    rows = []
    for c in candidates:
        pair, in_user_dir = by_candidate.get(c["physical_id"], (None, False))
        rows.append((c, counts[pair], in_user_dir))
    return sorted(rows, key=priority)


def review_candidates(events, analysis, batch_size=REVIEW_BATCH_SIZE, pool_size=REVIEW_POOL_SIZE):
    """Build batches from the top ranked voted, non-mandatory candidates."""
    candidates = [c for c, _, _ in rank_review_candidates(events, analysis)[:pool_size]]
    if not candidates:
        return []
    wanted = {pid for c in candidates for pid in (c["physical_id"], *c["evidence_ids"])}
    event_by_id = {}
    for event in events:
        if event.physical_id in wanted:
            event_by_id[event.physical_id] = event
            wanted.remove(event.physical_id)
            if not wanted:
                break
    batch = []
    for c in candidates:
        pid = c["physical_id"]
        entry = {"candidate_id": c["candidate_id"], "physical_id": pid, "evidence_ids": [pid],
                 "tactics": c["tactics"], "local_reasons": c["reasons"][:3], **vote_summary(c)}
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
    return [batch[i:i + batch_size] for i in range(0, len(batch), batch_size)]


VOTE_WEIGHTS = {"sigma_high": 0.25, "sigma_medium": 0.15, "rarity": 0.35}
STRUCTURAL_WEIGHT = 0.35
AGREEMENT_BONUS = 0.08
SEED_CONFIDENCE = 0.55     # confidence needed to trigger structural correlation (replaces score >= 0.82)


def confidence(c):
    """Weighted evidence with a bonus for independent agreement.

    Two rules learned from the step-2 regression:
      1. Structural score only counts when the local engine itself already trusts the record
         (>= 0.75). A 0.62 "executable in a download folder" is a weak signal and must not be
         amplified by also being rare: programs in user folders are rare by construction.
      2. Agreement bonus requires two *independent* signals. sigma_medium + rarity both describe
         "an unusual program ran", so they are not independent and earn no bonus.
    """
    votes = effective_votes(c)
    base = (c["score"] if c["score"] >= 0.75 else 0.0) * STRUCTURAL_WEIGHT
    if "sigma" in votes:
        base += VOTE_WEIGHTS["sigma_medium"] if c.get("sigma_level") == "medium" else VOTE_WEIGHTS["sigma_high"]
    if "rarity" in votes:
        base += VOTE_WEIGHTS["rarity"]
    independent = len(votes - {"sigma"}) + (1 if "sigma" in votes and c.get("sigma_level") != "medium" else 0)
    if "sigma" in votes and c.get("sigma_level") == "medium" and not (votes - {"sigma"}):
        independent = 1
    bonus = AGREEMENT_BONUS * max(0, min(len(votes), independent) - 1)
    return min(1.0, round(base + bonus, 4))


def attach_votes(events, analysis, hits):
    """Merge the independent vote sources into the pool, then compute weighted confidence."""
    voters = [rarity_seeds(events, EvidenceIndex(events)), sigma_votes(hits)]
    event_by_id = {e.physical_id: e for e in events}
    existing = {c["physical_id"]: c for c in analysis["candidates"]}
    for voter in voters:
        for pid, marks in voter.items():
            c = existing.get(pid)
            if c is None:
                event = event_by_id[pid]
                c = {"candidate_id": pid, "physical_id": pid, "score": 0.0, "source": "votes",
                     "tactics": [], "evidence_ids": [pid], "reasons": [], "votes": [],
                     "action_id": f"execute:{event.hostname}:{event.process_key or pid}",
                     "evidence_location": (event.filepath, event.linenumber), "cross_source": False}
                analysis["candidates"].append(c)
                existing[pid] = c
            c.setdefault("votes", [])
            for vote, reason, tactic, *rest in marks:
                if vote == "net_rarity":
                    # Keep address rarity observable without granting a vote or confidence.
                    net_reasons = c.setdefault("net_rarity", [])
                    if reason not in net_reasons:
                        net_reasons.append(reason)
                elif vote not in c["votes"]:
                    c["votes"].append(vote)
                if vote == "sigma" and rest:
                    if c.get("sigma_level") not in ("critical", "high"):
                        c["sigma_level"] = rest[0]
                if vote == "rarity":
                    rarity_tactics = c.setdefault("rarity_tactics", [])
                    if tactic and tactic not in rarity_tactics:
                        rarity_tactics.append(tactic)
                if reason not in c["reasons"]:
                    c["reasons"].append(reason)
                if tactic:
                    c["tactics"] = sorted(set(c["tactics"]) | {tactic})
    for c in analysis["candidates"]:
        c["confidence"] = confidence(c)
    analysis["candidates"].sort(key=lambda c: c["physical_id"])
    return analysis


def make_seed_hook(stage1):
    """Build the analyze() seed hook: copy stage-1 votes into the fresh candidate dict, then promote
    locally trusted candidates whose confidence clears SEED_CONFIDENCE to correlation seed level.
    Pure votes still enter review, but cannot create local seeds without sufficient local evidence."""
    stage1_by_id = {c["physical_id"]: c for c in stage1["candidates"]}

    def hook(candidates, event_by_id):
        for pid, prev in stage1_by_id.items():
            if not (prev.get("votes") or prev.get("net_rarity")):
                continue
            c = candidates.get(pid)
            if c is None:
                c = {"candidate_id": pid, "physical_id": pid, "score": 0.0, "source": "votes",
                     "tactics": [], "evidence_ids": [pid], "reasons": []}
                candidates[pid] = c
                event = event_by_id[pid]
                c["action_id"] = f"execute:{event.hostname}:{event.process_key or pid}"
            c["votes"] = [vote for vote in prev.get("votes", []) if vote != "net_rarity"]
            if prev.get("net_rarity"):
                c["net_rarity"] = list(prev["net_rarity"])
            c["reasons"] = list(dict.fromkeys((*c["reasons"], *(r for r in prev["reasons"] if r not in c["reasons"]))))
            c["tactics"] = sorted(set(c["tactics"]) | set(prev["tactics"]))
            if "rarity_tactics" in prev:
                c["rarity_tactics"] = list(prev["rarity_tactics"])
            if prev.get("sigma_level"):
                c["sigma_level"] = prev["sigma_level"]
            c["confidence"] = confidence(c)
            if c["confidence"] >= SEED_CONFIDENCE and MINIMUM_EVIDENCE <= c["score"] < 0.82:
                c["score"] = 0.82
                c["reasons"].append(f"多路证据加权置信度 {c['confidence']:.2f}")
    return hook


def vote_summary(c):
    """Compact vote block for the model prompt."""
    votes = [vote for vote in (c.get("votes") or []) if vote != "net_rarity"]
    if not votes:
        return {}
    reasons = {}
    for v in votes:
        r = next((r for r in c["reasons"] if (v == "sigma" and r.startswith("Sigma"))
                  or (v == "rarity" and r not in c.get("net_rarity", ())
                      and any(s in r for s in ("罕见", "仅本主机", "刚写入", "首次", "同一 shell")))), "")
        reasons[v] = r[:120]
    return {"votes": votes, "vote_reasons": reasons}

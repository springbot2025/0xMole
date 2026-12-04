"""Apply structured candidate reviews before final selection."""

from collections import Counter
from copy import deepcopy
from time import monotonic

from ..correlation import host, process_identity
from ..data_pipeline import event_review_summary
from ..detection.zeek_connections import connection_behavior
from ..scoring import HIGH_CONFIDENCE, select_candidates
from .context import scene_context
from .explore import exploration_candidates
from .reviewer import MAX_SCENE_REQUESTS, REQUEST_SECONDS


def apply_reviews(analysis: dict, reviews: list[dict]) -> dict:
    """Apply validated reviews and preserve independently corroborated mandatory evidence."""
    result = deepcopy(analysis)
    candidates = {c["candidate_id"]: c for c in result["candidates"]}
    selection = analysis["selection"]
    threshold = selection["thresholds"]["minimum_evidence"]
    for review in reviews:
        cid = review["candidate_id"]
        c = candidates.get(cid)
        if c is None:
            c = deepcopy(review["discovered_candidate"])
            candidates[cid] = c
            result["candidates"].append(c)
            result["actions"].append({"action_id": c["action_id"], "physical_ids": [c["physical_id"]],
                                      "reason": "模型从原始日志发现的证据"})
            c["evidence_ids"] = list(dict.fromkeys(c["evidence_ids"] + review["evidence_ids"]))
        c["review"] = review
        if c["score"] < HIGH_CONFIDENCE:
            c["review_excluded"] = review["decision"] == "exclude"
            if review["decision"] == "support":
                if c["score"] < threshold:
                    if not review["tactics"] or not review["reason"].strip():
                        continue
                    if c.get("repeated_service_job") and len(c["evidence_ids"]) == 1:
                        c["review_promotion_block"] = "repeated_service_job_without_corroboration"
                        continue
                    c["score"] = threshold
                if len(review["evidence_ids"]) == 1:
                    c["unlinked_review_tactics"] = sorted(set(review["tactics"]) - set(c["tactics"]))
                c["tactics"] = sorted(set(c["tactics"] + review["tactics"]))
    result["prediction"], result["selection"] = select_candidates(result["candidates"],
        threshold=threshold, coverage=selection["coverage"])
    return result


def review_candidates(events, analysis):
    return next(_review_batches(events, analysis), [])


def review_scene(events, analysis, reviewer, mode, *, rule_hits, deadline=None, remaining_scenes=0, scene=None):
    """Apply the scene's review budget without judging a candidate twice."""
    if mode == "off" or (mode == "live" and reviewer.disabled_reason):
        return [], []
    if scene is None:
        scene = scene_context(events, analysis)
    candidates = analysis["candidates"]
    sources = {e.raw.get("SourceType") for e in events}
    missing_ecar = "ecar" not in sources and bool(sources & {"sysmon", "windows_security"})
    strong = not missing_ecar and _has_corroborated_coverage(candidates, rule_hits)
    selected_actions = {c["action_id"] for c in candidates if c["selected"]}
    exploration = []
    if not strong and (missing_ecar or len(selected_actions) < 2 or (rule_hits < 8 and len(selected_actions) < 4)):
        exploration = exploration_candidates(events, {c["physical_id"] for c in candidates})
    discoveries = {c["candidate_id"]: c for c in exploration}
    batches = _review_batches(events, analysis, strong=strong, exploration=exploration)
    reviews, reports = [], []
    attempts_left = MAX_SCENE_REQUESTS
    batch = next(batches, [])
    for position in range(1 if strong else MAX_SCENE_REQUESTS):
        if not attempts_left:
            break
        if deadline is not None and monotonic() + REQUEST_SECONDS > deadline:
            break
        if position and mode == "live" and not reviewer.can_review_extra(remaining_scenes):
            break
        if not batch:
            break
        next_batch = [] if strong else next(batches, [])
        decisions, info = reviewer.review(batch, mode, deadline=deadline,
                                          max_attempts=attempts_left, remaining_scenes=remaining_scenes,
                                          retry_invalid=not next_batch, scene=scene)
        attempts_left -= max(1, len(info.get("attempted_models", ())))
        summaries = {c["candidate_id"]: c["summary"] for c in batch if c.get("exploration")}
        exploration_reviewed = {}
        for decision in decisions:
            cid = decision["candidate_id"]
            if cid not in discoveries:
                reviews.append(decision)
                continue
            outcome = decision["decision"]
            if outcome == "support":
                if not decision["tactics"]:
                    outcome = "missing_tactic"
                elif not any(field in decision["reason"] for field in _evidence_fields(summaries[cid])):
                    outcome = "missing_quoted_field"
                else:
                    outcome = "accepted"
                    reviews.append(dict(decision, discovered_candidate=discoveries[cid]))
            exploration_reviewed[cid] = outcome
        outcomes = Counter(exploration_reviewed.get(cid, "no_decision") for cid in summaries)
        reports.append(dict(info, candidate_count=len(batch), decision_counts=dict(Counter(d["decision"] for d in decisions)),
                            exploration_count=len(summaries),
                            exploration_outcomes=dict(outcomes)))
        if info["status"] not in ("ok", "mock") and not info.get("invalid_result"):
            break
        batch = next_batch[:2] if info.get("invalid_result") and info.get("finish_reason") == "length" else next_batch
    return reviews, reports


def _evidence_fields(summary):
    """Summary fields that can carry behavioral evidence (not the source, type or time header)."""
    return [field for field in summary.split(" | ")
            if field.split("=", 1)[0] not in ("source", "type", "time")]


def _has_corroborated_coverage(candidates, rule_hits):
    if rule_hits < 8 or len(candidates) < 6:
        return False
    selected_actions = {c["action_id"] for c in candidates if c["selected"]}
    supported_actions = {c["action_id"] for c in candidates if c["selected"] and c.get("cross_source")}
    return len(selected_actions) >= 4 and len(supported_actions) * 2 >= len(selected_actions)


def _review_batches(events, analysis, *, strong=None, exploration=()):
    threshold = analysis["selection"]["thresholds"]["minimum_evidence"]
    adaptive = strong is not None
    explore = adaptive and not strong
    candidates = [c for c in analysis["candidates"] if c["score"] < HIGH_CONFIDENCE
                  and (explore or c["score"] >= threshold or c.get("source") == "zircolite"
                       or len(c["evidence_ids"]) > 1)]
    candidates.extend(exploration)
    if not candidates:
        return

    wanted = {pid for c in candidates for pid in c["evidence_ids"]}
    event_by_id = {}
    for event in events:
        if event.physical_id in wanted:
            event_by_id[event.physical_id] = event
            wanted.remove(event.physical_id)
            if not wanted:
                break

    linked = {}
    corroborated = set()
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
                corroborated.add(pid)
                if not c["tactics"]:
                    prioritized.add(pid)
                break

    if adaptive:
        existing = sorted((c for c in candidates if c["score"] >= threshold),
                          key=lambda c: (not c["selected"], c["physical_id"] in corroborated,
                                         c["score"], c.get("evidence_location", ()), c["physical_id"]))
    else:
        existing = sorted((c for c in candidates if c["score"] >= threshold),
                          key=lambda c: (c["physical_id"] not in prioritized, not c["selected"],
                                         -c["score"], c["physical_id"]))
    covered = set(analysis["selection"].get("covered_action_ids", ()))
    pending = sorted((c for c in candidates if c["score"] < threshold and c.get("source") != "exploration"),
                     key=lambda c: (c["action_id"] in covered, c["physical_id"] not in corroborated,
                                    -c["score"], c.get("evidence_location", ()), c["physical_id"]))
    if not adaptive:
        first_by_action = {}
        for candidate in pending:
            first_by_action.setdefault(candidate["action_id"], candidate)
        pending = list(first_by_action.values())
        count = min(len(pending), max(3, 6 - len(existing)))
        yield _review_payload(pending[:count] + existing[:6 - count], event_by_id, linked, threshold)
        return

    dimensions = {}
    for c in candidates:
        event = event_by_id[c["physical_id"]]
        machine = host(event) or event.raw.get("Sensor")
        identity = process_identity(event)
        if identity is None and machine and event.raw.get("ProcessId"):
            identity = machine, str(event.raw["ProcessId"])
        behavior = c["action_id"]
        if event.raw.get("ZeekType") == "conn":
            behavior = connection_behavior(event)
        dimensions[c["candidate_id"]] = (behavior, machine, identity,
                                         event.raw.get("SourceType") or event.event_type)
    known = tuple(set() for _ in range(4))
    reviewed_tactics = set()

    def novelty(candidate):
        action, *entities = dimensions[candidate["candidate_id"]]
        return (action in known[0],
                candidate["action_id"] in covered,
                -len(set(candidate["tactics"]) - reviewed_tactics),
                -sum(bool(value) and value not in seen for value, seen in zip(entities, known[1:])))

    def take(pool, limit, selected):
        for _ in range(min(limit, len(pool))):
            best = min(range(len(pool)), key=lambda i: novelty(pool[i]))
            candidate = pool.pop(best)
            selected.append(candidate)
            reviewed_tactics.update(candidate["tactics"])
            for value, seen in zip(dimensions[candidate["candidate_id"]], known):
                if value:
                    seen.add(value)

    size, pending_slots = (3, 1) if strong else (4, 2)
    discovery_pool = list(exploration)
    seen_evidence = set()
    for _ in range(1 if strong else 2):
        selected = []
        take([c for c in pending if c["action_id"] not in covered and len(c["evidence_ids"]) > 1],
             1 if strong else 2, selected)
        selected_ids = {c["candidate_id"] for c in selected}
        pending = [c for c in pending if c["candidate_id"] not in selected_ids]
        take(discovery_pool, min(3, size - len(selected) - bool(existing)), selected)
        take(pending, max(pending_slots, size - len(existing)) - len(selected), selected)
        take(existing, size - len(selected), selected)
        take(pending, size - len(selected), selected)
        take(discovery_pool, size - len(selected), selected)
        if not selected:
            return
        fresh_links = {}
        for c in selected:
            pid = c["physical_id"]
            peer = linked.get(pid)
            if peer in seen_evidence:
                available = [other for other in c["evidence_ids"]
                             if other != pid and other not in seen_evidence and other in event_by_id]
                source = event_by_id[pid].raw.get("SourceType")
                peer = min(available, key=lambda other: event_by_id[other].raw.get("SourceType") == source,
                           default=None)
            if peer:
                fresh_links[pid] = peer
        pending_actions = {c["physical_id"]: c["action_id"] for c in pending}
        batch = _review_payload(selected, event_by_id, fresh_links, threshold,
                                seen_evidence=seen_evidence, pending_actions=pending_actions)
        seen_evidence.update(pid for entry in batch for pid in entry["evidence_ids"])
        pending = [c for c in pending if c["physical_id"] not in seen_evidence]
        existing = [c for c in existing if c["physical_id"] not in seen_evidence]
        discovery_pool = [c for c in discovery_pool if c["physical_id"] not in seen_evidence]
        yield batch


def _review_payload(selected, event_by_id, linked, threshold, *, seen_evidence=(), pending_actions=None):
    batch = []
    primaries = {c["physical_id"] for c in selected}
    pending_actions = pending_actions or {}
    for c in selected:
        pid = c["physical_id"]
        entry = {
            "candidate_id": c["candidate_id"], "physical_id": pid, "evidence_ids": [pid],
            "tactics": c["tactics"], "reasons": c["reasons"][:2], "summary": event_review_summary(event_by_id[pid]),
        }
        if c["score"] < threshold:
            entry["below_threshold"] = True
        if job := c.get("repeated_service_job"):
            entry["reasons"].append(f"同一服务脚本在 {job['hosts']} 台主机共出现 {job['records']} 次")
        if c.get("source") == "exploration":
            entry["exploration"] = True
            if c.get("needs_context"):
                entry["needs_context"] = True
        if other := linked.get(pid):
            entry["context"] = {"physical_id": other,
                                "summary": event_review_summary(event_by_id[other], max_bytes=360)}
            entry["evidence_ids"].append(other)
            primary, context = event_by_id[pid], event_by_id[other]
            needs_chain = c.get("source") in ("windows_launch_connection", "linux_runtime_audit")
            if needs_chain:
                # Keep a different pending action available as a primary in the next batch.
                extra = next((item for item in c["evidence_ids"]
                              if item not in (pid, other) and item in event_by_id and item not in seen_evidence
                              and (item in primaries or pending_actions.get(item, c["action_id"]) == c["action_id"])), None)
                if extra:
                    entry["related"] = {
                        "physical_id": extra, "summary": event_review_summary(event_by_id[extra], max_bytes=320),
                    }
                    entry["evidence_ids"].append(extra)
            if host(primary) and host(primary) == host(context):
                entry["relation"] = "same host"
                process = process_identity(primary)
                if process and process == process_identity(context):
                    entry["relation"] = "same host and ProcessGuid"
                elif (primary.process_key and context.parent_process_key == primary.process_key
                      or context.process_key and primary.parent_process_key == context.process_key):
                    entry["relation"] = "parent and child ProcessGuid"
                elif needs_chain:
                    entry["relation"] = "host audit and container runtime linkage" if c["source"] == "linux_runtime_audit" else "linked process launch and network evidence"
        batch.append(entry)
    return batch

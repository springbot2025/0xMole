"""Deterministic demo detection; thresholds are illustrative, not calibrated."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import re

from .models import Event

HIGH_CONFIDENCE = 0.90
MINIMUM_EVIDENCE = 0.70
CORRELATION_SECONDS = 600


def _time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return result if result.tzinfo is not None else None
    except ValueError:
        return None


def _fallback_reason(event: Event) -> str | None:
    if event.event_type != "process" or not event.command_line:
        return None
    image = event.raw.get("Image", "").lower().replace("/", "\\").split("\\")[-1]
    if image not in {"powershell.exe", "pwsh.exe"}:
        return None
    command = event.command_line.lower()
    if re.search(r"(?:^|\s)-encodedcommand(?:\s|$)", command):
        return "Python 补充检测：PowerShell -EncodedCommand（演示特征，仍可能有合法用途）"
    if "downloadstring(" in command:
        return "Python 补充检测：PowerShell DownloadString（演示特征，仍可能有合法用途）"
    return None


def _candidate(event, score, source, reason, *, tactics=(), action_id=None, evidence_ids=None):
    return {
        "candidate_id": event.physical_id, "physical_id": event.physical_id,
        "score": score, "source": source, "tactics": list(tactics),
        "evidence_ids": evidence_ids or [event.physical_id], "reasons": [reason],
        "action_id": action_id or f"execute:{event.hostname}:{event.process_key or event.physical_id}",
        "selected": False,
    }


def _select(candidates: list[dict]) -> tuple[dict, dict]:
    ranked = sorted(candidates, key=lambda c: (-c["score"], c["physical_id"]))
    mandatory = [c for c in ranked if c["score"] >= HIGH_CONFIDENCE]
    selected = {c["physical_id"] for c in mandatory}
    covered = {c["action_id"] for c in mandatory}
    greedy = []
    for c in ranked:
        if (c["physical_id"] in selected or c.get("review_excluded")
                or c["score"] < MINIMUM_EVIDENCE or c["action_id"] in covered):
            continue
        selected.add(c["physical_id"])
        covered.add(c["action_id"])
        greedy.append(c["physical_id"])
    tactics = {}
    for c in ranked:
        c["selected"] = c["physical_id"] in selected
        if c.get("review_excluded") and c["score"] < HIGH_CONFIDENCE:
            continue
        # TA evidence ranks independently; never union it into physical_id_set.
        for tactic in c["tactics"]:
            ids = tactics.setdefault(tactic, [])
            if len(ids) < 3 and c["physical_id"] not in ids:
                ids.append(c["physical_id"])
    return {"ta_physical_ids": dict(sorted(tactics.items())), "physical_id_set": sorted(selected)}, {
        "mandatory_ids": sorted(c["physical_id"] for c in mandatory), "greedy_ids": greedy,
        "rejected_ids": sorted(c["physical_id"] for c in candidates if not c["selected"]),
        "covered_action_ids": sorted(covered),
        "thresholds": {"high_confidence": HIGH_CONFIDENCE, "minimum_evidence": MINIMUM_EVIDENCE,
                       "correlation_seconds": CORRELATION_SECONDS},
        "note": "演示启发式阈值，未用训练集校准；Action 覆盖不等于官方真实步骤覆盖。",
    }


def analyze(events: list[Event], hits: list[dict]) -> dict:
    """Convert engine hits, supplement gaps, correlate concrete actions, then select."""
    event_by_id = {event.physical_id: event for event in events}
    candidates = {}
    for hit in hits:
        event = event_by_id.get(hit["physical_id"])
        if event is None:
            raise ValueError("Zircolite returned an ID outside the scenario index")
        score = {"critical": 0.98, "high": 0.95, "medium": 0.80, "low": 0.60}.get(hit["level"], 0.50)
        reason = f"Zircolite/Sigma {hit['rule_id']}: {hit['title']}"
        if event.physical_id not in candidates:
            candidates[event.physical_id] = _candidate(event, score, "zircolite", reason, tactics=hit["tactics"])
        else:
            c = candidates[event.physical_id]
            c["score"] = max(c["score"], score)
            c["tactics"] = sorted(set(c["tactics"] + hit["tactics"]))
            c["reasons"].append(reason)
    for event in events:
        if event.physical_id not in candidates and (reason := _fallback_reason(event)):
            candidates[event.physical_id] = _candidate(event, 0.92, "python_supplement", reason, tactics=["TA0002"])

    seeds = [(event_by_id[c["physical_id"]], _time(event_by_id[c["physical_id"]].timestamp))
             for c in sorted(candidates.values(), key=lambda c: c["physical_id"])
             if c["score"] >= HIGH_CONFIDENCE]
    for event in events:
        if (event.physical_id in candidates or event.event_type != "network"
                or not event.dst_ip or not event.hostname or not event.process_key):
            continue
        timestamp = _time(event.timestamp)
        if timestamp is None:
            continue
        for seed, start in seeds:
            if (seed.event_type != "process" or seed.hostname != event.hostname
                    or seed.process_key != event.process_key or start is None
                    or not 0 <= (timestamp - start).total_seconds() <= CORRELATION_SECONDS):
                continue
            action = f"network:{event.hostname}:{event.process_key}:{event.dst_ip}:{event.raw.get('DestinationPort', '')}"
            reason = f"同主机、同强进程标识且在 {CORRELATION_SECONDS}s 内关联到 {seed.physical_id}；网络本身不证明 C2"
            candidates[event.physical_id] = _candidate(
                event, 0.76, "process_correlation", reason, action_id=action,
                evidence_ids=[seed.physical_id, event.physical_id])
            break

    candidate_list = sorted(candidates.values(), key=lambda c: c["physical_id"])
    groups = {}
    for c in candidate_list:
        groups.setdefault(c["action_id"], []).append(c["physical_id"])
    actions = [{"action_id": identity, "physical_ids": ids,
                "reason": "共同的具体进程执行实例或同进程目的连接；不是 ATT&CK 标签或真实步骤"}
               for identity, ids in sorted(groups.items())]
    prediction, selection = _select(candidate_list)
    return {"prediction": prediction, "actions": actions, "candidates": candidate_list, "selection": selection}


def apply_reviews(analysis: dict, reviews: list[dict]) -> dict:
    """Apply reviews already validated by reviewer.py; high-confidence seeds remain."""
    result = deepcopy(analysis)
    candidates = {c["candidate_id"]: c for c in result["candidates"]}
    for review in reviews:
        c = candidates[review["candidate_id"]]
        c["review"] = review
        if c["score"] < HIGH_CONFIDENCE:
            c["review_excluded"] = review["decision"] == "exclude"
            if review["decision"] == "support":
                c["tactics"] = sorted(set(c["tactics"] + review["tactics"]))
    result["prediction"], result["selection"] = _select(result["candidates"])
    return result

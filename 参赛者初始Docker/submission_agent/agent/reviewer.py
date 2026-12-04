"""One-shot subprocess bridge; Python owns admission and the global cost ledger."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid


# Priority order and prices (yuan per million tokens) follow the contest gateway contract.
MODEL_PROFILES = {
    "glm-5.3-flash": ("max", 0.8, 2.8),
    "deepseek-v4.1-flash": ("max", 2, 8),
    "hy4": ("max", 6, 18),
    "glm-5.3": ("max", 8, 28),
}
REQUEST_SECONDS = 45
CAMPAIGN_REVIEW_SECONDS = 50 * 60
INPUT_LIMIT, OUTPUT_LIMIT = 8000, 2000
REVIEW_BUDGET_YUAN = 2.40
MAX_SCENE_REQUESTS = 2


def request_reserve(model):
    _, input_price, output_price = MODEL_PROFILES[model]
    return (INPUT_LIMIT * input_price + OUTPUT_LIMIT * output_price) / 1_000_000


def changes_output(review: dict, candidate: dict, task: str = "review") -> bool:
    """Whether accepting this verdict would alter the local prediction."""
    if task == "tactics":
        return review["decision"] == "support" and bool(review["tactics"])
    promoted = candidate.get("below_threshold") or candidate.get("exploration")
    if review["decision"] == "support":
        return bool(promoted)
    return review["decision"] == "exclude" and not promoted


class ReviewSession:
    def __init__(self, binary: Path):
        self.binary = binary
        self.accounted_yuan = 0.0
        self.live_attempts = 0
        self.usage_reports = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.started = time.monotonic()
        try:
            models = json.loads(os.environ.get("OPENAI_MODEL", "[]"))
        except ValueError:
            models = []
        if isinstance(models, str):
            models = [models]
        self.models = [model for model in MODEL_PROFILES if isinstance(models, list) and model in models]
        self.disabled_reason = self.live_disabled_reason()

    def live_disabled_reason(self):
        if os.environ.get("MOLE_VERIFIED_TOKEN_LIMITS") != "1":
            return "网关计费上限尚未验证"
        if not os.environ.get("OPENAI_BASE_URL") or not os.environ.get("OPENAI_API_KEY"):
            return "缺少网关地址或任务凭据"
        if not self.models:
            return "平台名单中没有已适配的模型"
        return None

    def can_review_extra(self, remaining_scenes, *, model=None):
        if self.disabled_reason or not self.models:
            return False
        reserve = request_reserve(self.models[0])
        return self.accounted_yuan + reserve * remaining_scenes + request_reserve(model or self.models[0]) <= REVIEW_BUDGET_YUAN

    def review(self, candidates: list[dict], mode: str, *, deadline=None,
               max_attempts=MAX_SCENE_REQUESTS, remaining_scenes=0,
               retry_invalid=True, scene=None, task="review") -> tuple[list[dict], dict]:
        """Ask the primary model, then let a second model confirm verdicts that would change output."""
        reviews, report = self._review_primary(candidates, mode, deadline=deadline, max_attempts=max_attempts,
                                               remaining_scenes=remaining_scenes, retry_invalid=retry_invalid,
                                               scene=scene, task=task)
        if mode != "live" or report.get("status") != "ok" or not reviews:
            return reviews, report
        return self._verify(candidates, reviews, report, deadline=deadline,
                            remaining_scenes=remaining_scenes, scene=scene, task=task)

    def _verify(self, candidates, reviews, report, *, deadline, remaining_scenes, scene, task):
        by_id = {c["candidate_id"]: c for c in candidates}
        pending = [r for r in reviews if changes_output(r, by_id[r["candidate_id"]], task)]
        if not pending:
            return reviews, report
        primary = report.get("model")
        verifier = next((model for model in self.models if model != primary), None)
        status = None
        review_deadline = self.started + CAMPAIGN_REVIEW_SECONDS
        if deadline is not None:
            review_deadline = min(review_deadline, deadline)
        if verifier is None:
            status = "no_second_model"
        elif time.monotonic() + REQUEST_SECONDS > review_deadline:
            status = "deadline"
        elif not self.can_review_extra(remaining_scenes, model=verifier):
            status = "budget"
        if status:
            # Without a second opinion keep the validated primary verdicts.
            return reviews, dict(report, verification={"status": status, "checked": 0})
        subset = [by_id[r["candidate_id"]] for r in pending]
        votes, info = self._attempt(subset, "live", verifier, {"mode": "live", "status": "disabled",
                                                                "accounted_yuan": self.accounted_yuan},
                                    scene=scene, task=task)
        verification = {"model": verifier, "status": info["status"], "checked": len(subset)}
        report = dict(report, accounted_yuan=round(self.accounted_yuan, 6), verification=verification)
        if info["status"] != "ok":
            if info.get("http_status") in (401, 403):
                self.disabled_reason = "比赛网关拒绝任务凭据"
            elif info.get("http_status") in (400, 404, 422) and verifier in self.models:
                self.models.remove(verifier)
            return reviews, report
        votes = {vote["candidate_id"]: vote for vote in votes}
        checked = {r["candidate_id"] for r in pending}
        merged, agreed = [], 0
        for review in reviews:
            cid = review["candidate_id"]
            vote = votes.get(cid)
            if cid not in checked:
                merged.append(review)
                continue
            if vote and vote["decision"] == review["decision"]:
                common = sorted(set(review["tactics"]) & set(vote["tactics"]))
                if not (review["decision"] == "support" and task == "tactics" and not common):
                    agreed += 1
                    merged.append(dict(review, tactics=common or review["tactics"],
                                       evidence_ids=list(dict.fromkeys(review["evidence_ids"] + vote["evidence_ids"])),
                                       verified_by=verifier))
                    continue
            merged.append(dict(review, decision="uncertain", tactics=[], evidence_ids=[review["evidence_ids"][0]],
                               overruled=(vote or {}).get("decision", "none"), verified_by=verifier))
        verification.update(agreed=agreed, overruled=len(checked) - agreed)
        return merged, report

    def _review_primary(self, candidates: list[dict], mode: str, *, deadline=None,
                        max_attempts=MAX_SCENE_REQUESTS, remaining_scenes=0,
                        retry_invalid=True, scene=None, task="review") -> tuple[list[dict], dict]:
        info = {"mode": mode, "status": "disabled", "accounted_yuan": self.accounted_yuan,
                "note": "未调用模型；沿用本地结果"}
        if mode == "off" or not candidates:
            return [], dict(info, status="no_candidates") if mode != "off" else info
        review_deadline = self.started + CAMPAIGN_REVIEW_SECONDS
        if deadline is not None:
            review_deadline = min(review_deadline, deadline)
        if time.monotonic() + REQUEST_SECONDS > review_deadline:
            return [], dict(info, status="deadline", note="全局复核截止时间已到，沿用本地结果")
        if not self.binary.is_file():
            return [], dict(info, status="unavailable", note="Go/Eino 二进制未构建；沿用本地结果")
        if mode != "live":
            return self._attempt(candidates, mode, next(iter(MODEL_PROFILES)), info, scene=scene, task=task)
        if self.disabled_reason:
            return [], dict(info, status="disabled", note=self.disabled_reason)

        attempts, attempted_candidates = [], []
        queue = list(self.models)
        batch = candidates
        while queue and len(attempts) < max_attempts:
            model = queue.pop(0)
            if time.monotonic() + REQUEST_SECONDS > review_deadline:
                break
            if attempts and not self.can_review_extra(remaining_scenes, model=model):
                break
            count = self.live_attempts
            reviews, result = self._attempt(batch, mode, model, info, scene=scene, task=task)
            if self.live_attempts != count:
                attempts.append(model)
                attempted_candidates.append([c["candidate_id"] for c in batch])
            http_status = result.get("http_status")
            if http_status in (401, 403):
                self.disabled_reason = "比赛网关拒绝任务凭据"
            elif http_status in (400, 404, 422):
                self.models.remove(model)
                if not self.models:
                    self.disabled_reason = "平台名单中的已适配模型均拒绝复核请求"
            report = dict(result, attempted_models=attempts, attempted_candidates=attempted_candidates)
            if not result.get("retryable"):
                return reviews, report
            if result.get("invalid_result") and len(batch) > 1:
                if not retry_invalid:
                    return reviews, report
                size = (len(batch) + 1) // 2
                smaller = batch[:size]
                if all(c.get("exploration") for c in smaller):
                    local = next((c for c in batch[size:] if not c.get("exploration")), None)
                    if local:
                        smaller[-1] = local
                batch = smaller
                queue.insert(0, model)
        if attempts:
            return [], report
        return [], dict(info, status="deadline")

    def _attempt(self, candidates, mode, model, info, *, scene=None, task="review"):
        effort, input_price, output_price = MODEL_PROFILES[model]
        reserve = request_reserve(model) if mode == "live" else 0.0
        info = dict(info, model=model, reasoning_effort=effort, accounted_yuan=self.accounted_yuan)
        if self.accounted_yuan + reserve > REVIEW_BUDGET_YUAN:
            return [], dict(info, status="budget_exhausted")
        request_id = uuid.uuid4().hex
        request = {"schema_version": "1", "request_id": request_id, "mode": mode,
                   "model": model, "reasoning_effort": effort, "task": task,
                   "candidates": candidates,
                   "limits": {"max_input_tokens": INPUT_LIMIT, "max_output_tokens": OUTPUT_LIMIT, "timeout_seconds": REQUEST_SECONDS}}
        if scene:
            request["scene"] = scene
        self.accounted_yuan += reserve
        if mode == "live":
            self.live_attempts += 1
        try:
            completed = subprocess.run([str(self.binary)], input=json.dumps(request), text=True,
                                       capture_output=True, timeout=REQUEST_SECONDS, check=True)
            response = json.loads(completed.stdout)
            if (response.get("schema_version") != "1" or response.get("request_id") != request_id
                    or response.get("engine") != "eino"
                    or response.get("model") != request["model"]):
                raise ValueError("Invalid review envelope")
            usage = response.get("usage")
            if mode == "live" and isinstance(usage, dict):
                input_tokens, output_tokens = usage.get("input_tokens"), usage.get("output_tokens")
                if all(type(n) is int and n >= 0 for n in (input_tokens, output_tokens)):
                    self.usage_reports += 1
                    self.input_tokens += input_tokens
                    self.output_tokens += output_tokens
                    actual = (input_tokens * input_price + output_tokens * output_price) / 1_000_000
                    self.accounted_yuan += actual - reserve
                    if input_tokens > request["limits"]["max_input_tokens"] or output_tokens > request["limits"]["max_output_tokens"]:
                        self.disabled_reason = "网关报告的计费用量超出请求上限"
                        return [], dict(info, status="limit_exceeded", accounted_yuan=round(self.accounted_yuan, 6),
                                        note=self.disabled_reason)
            status = response.get("status")
            if status == "gateway_error":
                http_status = response.get("http_status")
                return [], dict(info, status="failed", http_status=http_status,
                                retryable=http_status in (400, 404, 422, 500, 502, 503, 504),
                                accounted_yuan=round(self.accounted_yuan, 6), note="网关请求失败")
            if status == "invalid_result":
                return [], dict(info, status="failed", retryable=True, invalid_result=True,
                                finish_reason=response.get("finish_reason"),
                                accounted_yuan=round(self.accounted_yuan, 6), note="模型响应格式无效")
            if status != ("mock" if mode == "mock" else "ok"):
                raise ValueError("Invalid review result")
            reviews = response.get("reviews")
            if not isinstance(reviews, list):
                raise ValueError("Missing review list")
            allowed = {c["candidate_id"]: set(c["evidence_ids"]) for c in candidates}
            physical_ids = {c["candidate_id"]: c.get("physical_id", c["candidate_id"]) for c in candidates}
            seen = set()
            for item in reviews:
                cid = item.get("candidate_id")
                if cid not in allowed or cid in seen or item.get("decision") not in {"support", "exclude", "uncertain"}:
                    raise ValueError("Unknown or duplicate candidate")
                seen.add(cid)
                ids, tactics = item.get("evidence_ids"), item.get("tactics")
                if (not isinstance(ids, list) or any(not isinstance(i, str) for i in ids)
                        or not set(ids).issubset(allowed[cid]) or not isinstance(tactics, list)
                        or (item["decision"] != "uncertain" and physical_ids[cid] not in ids)
                        or any(not isinstance(t, str) or not re.fullmatch(r"TA\d{4}", t) for t in tactics)
                        or not isinstance(item.get("reason"), str)):
                    raise ValueError("Invalid review evidence or tactic")
            return reviews, dict(info, status=response["status"], engine="eino",
                                 finish_reason=response.get("finish_reason"),
                                 accounted_yuan=round(self.accounted_yuan, 6),
                                 note="模拟响应，未调用真实模型" if mode == "mock" else "真实网关响应已校验")
        except subprocess.TimeoutExpired:
            return [], dict(info, status="failed", retryable=True,
                            accounted_yuan=round(self.accounted_yuan, 6), note="复核超时")
        except (subprocess.SubprocessError, ValueError, OSError, TypeError, AttributeError):
            # Do not print raw stderr, gateway bodies or exception URLs with possible secrets.
            return [], dict(info, status="failed", accounted_yuan=round(self.accounted_yuan, 6),
                            note="复核失败或超时，沿用本地结果")

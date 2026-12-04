"""One-shot subprocess bridge; Python owns admission and the global cost ledger."""
from __future__ import annotations

from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time
import uuid


# Official prices per million tokens (input, output). Preference order for live calls.
MODEL_PRICES = {"glm-5.3-flash": (0.8, 2.8), "glm-5.3": (8.0, 28.0), "deepseek-v4.1-flash": (2.0, 8.0),
                "hy4-flash": (0.5, 2.0), "hy4": (6.0, 18.0)}
MODEL_EFFORT = {"glm-5.3-flash": "low", "glm-5.3": "low", "deepseek-v4.1-flash": "none", "hy4-flash": "low", "hy4": "low"}
BUDGET_YUAN = 12.0
GLOBAL_REVIEW_SECONDS = 50 * 60
SCENE_FAILURE_LIMIT = 3
GLOBAL_FAILURE_LIMIT = 10
MAX_INPUT_TOKENS = 8000
MAX_OUTPUT_TOKENS = 4000


class ReviewSession:
    def __init__(self, binary: Path):
        self.model = self._pick_model()
        self.price = MODEL_PRICES[self.model]
        self.binary = binary
        self.accounted_yuan = 0.0
        self.live_attempts = 0
        self.usage_reports = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.started = time.monotonic()
        self._lock = threading.Lock()
        self._disabled_reason = self.live_disabled_reason()
        self.scene_budget = {}
        self.scene_spent = defaultdict(float)
        self.scene_failures = defaultdict(int)
        self._scene_streak = defaultdict(int)
        self.global_failures = 0

    @property
    def disabled_reason(self):
        with self._lock:
            return self._disabled_reason

    def stats(self):
        with self._lock:
            return {name: getattr(self, name) for name in (
                "accounted_yuan", "live_attempts", "global_failures", "usage_reports", "input_tokens", "output_tokens")}

    def remaining_yuan(self):
        with self._lock:
            return max(0.0, BUDGET_YUAN - self.accounted_yuan)

    def can_review(self, scene):
        with self._lock:
            return not self._disabled_reason and self._scene_streak[scene] < SCENE_FAILURE_LIMIT

    def reserve(self, scene, estimate_yuan):
        """Atomically admit one live request against both ledgers."""
        with self._lock:
            if self._disabled_reason or self._scene_streak[scene] >= SCENE_FAILURE_LIMIT:
                return False
            if round(self.accounted_yuan + estimate_yuan, 9) > BUDGET_YUAN:
                self._disabled_reason = "budget_exhausted"
                return False
            if round(self.scene_spent[scene] + estimate_yuan, 9) > self.scene_budget.get(scene, 0.60):
                return False
            self.accounted_yuan += estimate_yuan
            self.scene_spent[scene] += estimate_yuan
            self.live_attempts += 1
            return True

    def settle(self, scene, reserved, actual_yuan):
        """Keep the reservation when the gateway does not report billable usage."""
        with self._lock:
            if actual_yuan is not None:
                delta = actual_yuan - reserved
                self.accounted_yuan += delta
                self.scene_spent[scene] += delta

    def record_batch_result(self, scene, status):
        """Record live results in completion order, excluding requests not admitted."""
        with self._lock:
            if status == "ok" and self._scene_streak[scene] < SCENE_FAILURE_LIMIT:
                self._scene_streak[scene] = 0
            elif status in ("failed", "limit_exceeded"):
                self.scene_failures[scene] += 1
                self._scene_streak[scene] += 1
                self.global_failures += 1
                if self.global_failures >= GLOBAL_FAILURE_LIMIT and not self._disabled_reason:
                    self._disabled_reason = "global_failure_limit"

    @staticmethod
    def _pick_model():
        try:
            models = json.loads(os.environ.get("OPENAI_MODEL", "[]"))
        except ValueError:
            models = []
        for name in MODEL_PRICES:  # cheapest first in the preference table above
            if isinstance(models, list) and name in models:
                return name
        return "glm-5.3-flash"

    @staticmethod
    def live_disabled_reason():
        if os.environ.get("MOLE_VERIFIED_TOKEN_LIMITS") != "1":
            return "网关计费上限尚未验证"
        try:
            models = json.loads(os.environ.get("OPENAI_MODEL", "[]"))
        except ValueError:
            models = []
        if not isinstance(models, list) or not any(m in models for m in MODEL_PRICES):
            return "模型名单中没有可用模型"
        if not os.environ.get("OPENAI_BASE_URL") or not os.environ.get("OPENAI_API_KEY"):
            return "缺少凭据"
        return None

    def review(self, candidates: list[dict], mode: str, context: str = "", *, scene: str = "", timeout: float = 75) -> tuple[list[dict], dict]:
        def info(status, note="未调用模型；沿用本地结果", **extra):
            return {"mode": mode, "status": status, "accounted_yuan": round(self.stats()["accounted_yuan"], 6),
                    "note": note, **extra}

        if mode == "off" or not candidates:
            return [], info("disabled" if mode == "off" else "no_candidates")
        if timeout <= 0 or time.monotonic() - self.started >= GLOBAL_REVIEW_SECONDS:
            return [], info("deadline", "复核截止时间已到，沿用本地结果")
        if mode == "live" and (reason := self.disabled_reason):
            return [], info("disabled", reason)
        if not self.binary.is_file():
            return [], info("unavailable", "Go/Eino 二进制未构建；沿用本地结果")
        request_id = uuid.uuid4().hex
        request = {"schema_version": "1", "request_id": request_id, "mode": mode,
                   "model": self.model, "reasoning_effort": MODEL_EFFORT.get(self.model, "low"),
                   "scenario_context": context[:1500], "candidates": candidates,
                   "limits": {"max_input_tokens": MAX_INPUT_TOKENS, "max_output_tokens": MAX_OUTPUT_TOKENS,
                              "timeout_seconds": max(1, min(60, int(timeout - 2)))}}
        request_json = json.dumps(request)
        estimated = (MAX_INPUT_TOKENS * self.price[0] + MAX_OUTPUT_TOKENS * self.price[1]) / 1_000_000
        if mode == "live" and not self.reserve(scene, estimated):
            if self.can_review(scene) or self.disabled_reason == "budget_exhausted":
                return [], info("budget_exhausted")
            return [], info("disabled")
        try:
            completed = subprocess.run([str(self.binary)], input=request_json, text=True,
                                       capture_output=True, timeout=timeout, check=True)
            response = json.loads(completed.stdout)
            if (response.get("schema_version") != "1" or response.get("request_id") != request_id
                    or response.get("engine") != "eino"
                    or response.get("model") != request["model"]):
                raise ValueError("Invalid review envelope")
            usage = response.get("usage")
            if mode == "live" and isinstance(usage, dict):
                input_tokens, output_tokens = usage.get("input_tokens"), usage.get("output_tokens")
                if all(type(n) is int and n >= 0 for n in (input_tokens, output_tokens)):
                    overrun = input_tokens > MAX_INPUT_TOKENS or output_tokens > MAX_OUTPUT_TOKENS
                    with self._lock:
                        self.usage_reports += 1
                        self.input_tokens += input_tokens
                        self.output_tokens += output_tokens
                        if overrun:
                            self._disabled_reason = "网关报告的计费用量超出请求上限"
                    actual = (input_tokens * self.price[0] + output_tokens * self.price[1]) / 1_000_000
                    self.settle(scene, estimated, actual)
                    if overrun:
                        return [], info("limit_exceeded", self.disabled_reason)
            if response.get("status") != ("mock" if mode == "mock" else "ok"):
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
            return reviews, info(response["status"], engine="eino",
                                 note="模拟响应，未调用真实模型" if mode == "mock" else "真实网关响应已校验")
        except (subprocess.SubprocessError, ValueError, OSError, TypeError, AttributeError):
            # Do not print raw stderr, gateway bodies or exception URLs with possible secrets.
            return [], info("failed", "复核失败或超时，沿用本地结果")

"""One-shot subprocess bridge; Python owns admission and the global cost ledger."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid


# Official prices per million tokens (input, output). Preference order for live calls.
MODEL_PRICES = {"glm-5.3-flash": (0.8, 2.8), "glm-5.3": (8.0, 28.0), "deepseek-v4.1-flash": (2.0, 8.0),
                "hy4-flash": (0.5, 2.0), "hy4": (6.0, 18.0)}
MODEL_EFFORT = {"glm-5.3-flash": "low", "glm-5.3": "low", "deepseek-v4.1-flash": "none", "hy4-flash": "low", "hy4": "low"}
BUDGET_YUAN = 2.40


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
        self.disabled_reason = self.live_disabled_reason()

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

    def review(self, candidates: list[dict], mode: str, context: str = "") -> tuple[list[dict], dict]:
        info = {"mode": mode, "status": "disabled", "accounted_yuan": self.accounted_yuan,
                "note": "未调用模型；沿用本地结果"}
        if mode == "off" or not candidates:
            return [], dict(info, status="no_candidates") if mode != "off" else info
        if time.monotonic() - self.started >= 50 * 60:
            return [], dict(info, status="deadline", note="全局复核截止时间已到，沿用本地结果")
        if not self.binary.is_file():
            return [], dict(info, status="unavailable", note="Go/Eino 二进制未构建；沿用本地结果")
        reserve = (8000 * self.price[0] + 2000 * self.price[1]) / 1_000_000 if mode == "live" else 0.0
        if mode == "live":
            if self.disabled_reason:
                return [], dict(info, status="disabled", note=self.disabled_reason)
        if self.accounted_yuan + reserve > BUDGET_YUAN:
            return [], dict(info, status="budget_exhausted")
        request_id = uuid.uuid4().hex
        request = {"schema_version": "1", "request_id": request_id, "mode": mode,
                   "model": self.model, "reasoning_effort": MODEL_EFFORT.get(self.model, "low"),
                   "scenario_context": context[:1500], "candidates": candidates,
                   "limits": {"max_input_tokens": 8000, "max_output_tokens": 4000, "timeout_seconds": 60}}
        self.accounted_yuan += reserve
        if mode == "live":
            self.live_attempts += 1
        try:
            completed = subprocess.run([str(self.binary)], input=json.dumps(request), text=True,
                                       capture_output=True, timeout=75, check=True)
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
                    actual = (input_tokens * self.price[0] + output_tokens * self.price[1]) / 1_000_000
                    self.accounted_yuan += actual - reserve
                    if input_tokens > request["limits"]["max_input_tokens"] or output_tokens > request["limits"]["max_output_tokens"]:
                        self.disabled_reason = "网关报告的计费用量超出请求上限"
                        return [], dict(info, status="limit_exceeded", accounted_yuan=round(self.accounted_yuan, 6),
                                        note=self.disabled_reason)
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
            return reviews, dict(info, status=response["status"], engine="eino",
                                 accounted_yuan=round(self.accounted_yuan, 6),
                                 note="模拟响应，未调用真实模型" if mode == "mock" else "真实网关响应已校验")
        except (subprocess.SubprocessError, ValueError, OSError, TypeError, AttributeError):
            # Do not print raw stderr, gateway bodies or exception URLs with possible secrets.
            return [], dict(info, status="failed", accounted_yuan=round(self.accounted_yuan, 6),
                            note="复核失败或超时，沿用本地结果")

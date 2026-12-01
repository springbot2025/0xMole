"""One-shot subprocess bridge; Python owns admission and the global cost ledger."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid


class ReviewSession:
    def __init__(self, binary: Path):
        self.binary = binary
        self.accounted_yuan = 0.0
        self.started = time.monotonic()

    def review(self, candidates: list[dict], mode: str) -> tuple[list[dict], dict]:
        info = {"mode": mode, "status": "disabled", "accounted_yuan": self.accounted_yuan,
                "note": "未调用模型；沿用本地结果"}
        if mode == "off" or not candidates:
            return [], info
        if time.monotonic() - self.started >= 50 * 60:
            return [], dict(info, status="deadline", note="全局复核截止时间已到，沿用本地结果")
        if not self.binary.is_file():
            return [], dict(info, status="unavailable", note="Go/Eino 二进制未构建；沿用本地结果")
        reserve = 0.032 if mode == "live" else 0.0
        if mode == "live":
            # The demo cannot certify a gateway's billing semantics for the user.
            if os.environ.get("MOLE_VERIFIED_TOKEN_LIMITS") != "1":
                return [], dict(info, status="disabled", note="网关计费上限尚未验证，未发起真实调用")
            try:
                models = json.loads(os.environ.get("OPENAI_MODEL", "[]"))
            except ValueError:
                models = []
            if (not isinstance(models, list) or "deepseek-v4.1-flash" not in models
                    or not os.environ.get("OPENAI_BASE_URL") or not os.environ.get("OPENAI_API_KEY")):
                return [], dict(info, status="disabled", note="缺少凭据或正式模型白名单；未发起调用")
        if self.accounted_yuan + reserve > 2.40:
            return [], dict(info, status="budget_exhausted")
        request_id = uuid.uuid4().hex
        request = {"schema_version": "1", "request_id": request_id, "mode": mode,
                   "model": "deepseek-v4.1-flash", "reasoning_effort": "none",
                   "candidates": candidates,
                   "limits": {"max_input_tokens": 8000, "max_output_tokens": 2000, "timeout_seconds": 20}}
        self.accounted_yuan += reserve
        try:
            completed = subprocess.run([str(self.binary)], input=json.dumps(request), text=True,
                                       capture_output=True, timeout=20, check=True)
            response = json.loads(completed.stdout)
            if (response.get("schema_version") != "1" or response.get("request_id") != request_id
                    or response.get("status") != ("mock" if mode == "mock" else "ok")
                    or response.get("engine") != "eino"
                    or response.get("model") != request["model"]):
                raise ValueError("Invalid review envelope")
            reviews = response.get("reviews")
            if not isinstance(reviews, list):
                raise ValueError("Missing review list")
            allowed = {c["candidate_id"]: set(c["evidence_ids"]) for c in candidates}
            seen = set()
            for item in reviews:
                cid = item.get("candidate_id")
                if cid not in allowed or cid in seen or item.get("decision") not in {"support", "exclude", "uncertain"}:
                    raise ValueError("Unknown or duplicate candidate")
                seen.add(cid)
                ids, tactics = item.get("evidence_ids"), item.get("tactics")
                if (not isinstance(ids, list) or any(not isinstance(i, str) for i in ids)
                        or not set(ids).issubset(allowed[cid]) or not isinstance(tactics, list)
                        or any(not isinstance(t, str) or not re.fullmatch(r"TA\d{4}", t) for t in tactics)
                        or not isinstance(item.get("reason"), str)):
                    raise ValueError("Invalid review evidence or tactic")
            usage = response.get("usage")
            if mode == "live" and isinstance(usage, dict):
                tokens = [usage.get("input_tokens"), usage.get("output_tokens")]
                if all(type(v) is int and v >= 0 for v in tokens):
                    actual = (tokens[0] * 2 + tokens[1] * 8) / 1_000_000
                    self.accounted_yuan += actual - reserve
            return reviews, dict(info, status=response["status"], engine="eino",
                                 accounted_yuan=round(self.accounted_yuan, 6),
                                 note="模拟响应，未调用真实模型" if mode == "mock" else "真实网关响应已校验")
        except (subprocess.SubprocessError, ValueError, OSError, TypeError, AttributeError):
            # Do not print raw stderr, gateway bodies or exception URLs with possible secrets.
            return [], dict(info, status="failed", accounted_yuan=round(self.accounted_yuan, 6),
                            note="复核失败或超时，保留预扣并沿用本地结果")

"""Optional, bounded OpenAI-compatible review transport."""

from __future__ import annotations

import http.client
import json
import os
from collections import Counter
from dataclasses import dataclass
from threading import Lock
from time import monotonic, sleep, time
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit


MAX_INPUT_BYTES = 48_000
MAX_OUTPUT_TOKENS = 1_024
DEEP_OUTPUT_TOKENS = 3_072
MAX_EXPLICIT_OUTPUT_TOKENS = 8_192
MAX_RESPONSE_BYTES = 256 * 1024
MAX_REQUEST_SECONDS = 25.0
DEEP_REQUEST_SECONDS = 90.0
MIN_REQUEST_SECONDS = 0.5
CHAT_OVERHEAD_TOKENS = 512
_RATE_LIMITED = object()

# Integer units are one tenth of a micro-yuan. Each price below is the cost
# per token in these units, using peak rates and no caching discounts.
UNITS_PER_YUAN = 10_000_000
SMALL_JOB_BUDGET = 30_000_000
LARGE_JOB_BUDGET = 200_000_000


@dataclass(frozen=True, slots=True)
class Model:
    name: str
    input_price: int
    output_price: int
    reasoning_effort: str


@dataclass(slots=True)
class SceneAllowance:
    limit: int
    committed: int = 0
    closed: bool = False


PLATFORM_MODELS = (
    Model("deepseek-v4.1-flash", 20, 80, "none"),
    Model("glm-5.3-flash", 8, 28, "low"),
    Model("hy4", 60, 180, "none"),
    Model("glm-5.3", 80, 280, "low"),
    Model("hy4-flash", 5, 20, "low"),
)
DEEPSEEK_MODEL = Model("deepseek-flash", 20, 80, "none")
SUPPORTED_EFFORTS = frozenset({"none", "low", "medium"})
REQUIRES_THINKING = frozenset({"glm-5.3-flash", "glm-5.3"})


@dataclass(frozen=True, slots=True)
class Endpoint:
    host: str
    port: int | None
    path: str
    tls: bool
    deepseek: bool


def _endpoint(value: str) -> Endpoint | None:
    if not value or len(value) > 2048 or any(
        character.isspace() or ord(character) < 32 or character == "\\"
        for character in value
    ):
        return None
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        return None
    if (parsed.scheme not in {"http", "https"} or not host or not parsed.netloc or
            parsed.username is not None or parsed.password is not None or
            parsed.fragment or parsed.query or "%" in host):
        return None
    path = parsed.path.rstrip("/")
    deepseek = host.rstrip(".") == "api.deepseek.com"
    if deepseek and (host != "api.deepseek.com" or parsed.scheme != "https" or
                     port not in {None, 443} or path not in
                     {"", "/v1", "/chat/completions", "/v1/chat/completions"}):
        return None
    if not path.endswith("/chat/completions"):
        path += "/chat/completions"
    return Endpoint(host, port, path, parsed.scheme == "https", deepseek)


def _offered_models(raw: str) -> set[str]:
    if not raw or len(raw) > 4096:
        return set()
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, RecursionError):
        value = raw
    if isinstance(value, str):
        return {value}
    if isinstance(value, list):
        return {name for name in value if isinstance(name, str)}
    return set()


def _strict_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("non-JSON constant")


def _model_json(response: dict) -> dict | None:
    choices = response.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return None
    choice = choices[0]
    if choice.get("finish_reason") not in ("stop", None):
        return None
    message = choice.get("message")
    if not isinstance(message, dict) or message.get("refusal"):
        return None
    content = message.get("content")
    if not isinstance(content, str) or len(content) > MAX_INPUT_BYTES:
        return None
    content = content.strip()
    lines = content.splitlines()
    if len(lines) >= 3 and lines[0].casefold() in {"```json", "```"} and lines[-1] == "```":
        content = "\n".join(lines[1:-1])
    try:
        result = json.loads(
            content, object_pairs_hook=_strict_pairs, parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        return None
    return result if isinstance(result, dict) else None


class ModelClient:
    """Share one client and its cost reservations across a complete job."""

    def __init__(self, endpoint: Endpoint, model: Model, key: str, budget: int) -> None:
        self._endpoint = endpoint
        self._model = model
        self._api_key = key
        self._budget = budget
        self._committed = 0
        self._unused_from_closed = 0
        self._disabled = False
        self._blocked_until = 0.0
        self._retry_gate = Lock()
        self._lock = Lock()
        self._counts: Counter[str] = Counter()

    @classmethod
    def from_environment(cls, scene_count: int) -> ModelClient | None:
        endpoint = _endpoint(os.environ.get("OPENAI_BASE_URL", "").strip())
        key = os.environ.get("OPENAI_API_KEY", "").strip()
        if (scene_count < 1 or endpoint is None or not key or len(key) > 4096 or
                any(not 33 <= ord(character) <= 126 for character in key)):
            return None
        offered = _offered_models(os.environ.get("OPENAI_MODEL", "").strip())
        available = (DEEPSEEK_MODEL,) if endpoint.deepseek else PLATFORM_MODELS
        model = next((item for item in available if item.name in offered), None)
        if model is None:
            return None
        budget = SMALL_JOB_BUDGET if scene_count <= 3 else LARGE_JOB_BUDGET
        return cls(endpoint, model, key, budget)

    @property
    def model_name(self) -> str:
        return self._model.name

    @property
    def enabled(self) -> bool:
        with self._lock:
            return not self._disabled

    def scene_allowance(self, scene_count: int) -> SceneAllowance:
        return SceneAllowance(self._budget // max(1, scene_count))

    def close_scene(self, allowance: SceneAllowance) -> None:
        with self._lock:
            if not allowance.closed:
                self._unused_from_closed += max(0, allowance.limit - allowance.committed)
                allowance.closed = True

    def diagnostics(self) -> dict:
        """Return aggregate counters suitable for diagnostics."""
        with self._lock:
            return {
                "model": self.model_name,
                "budget_cny": self._budget / UNITS_PER_YUAN,
                "accounted_cny": self._committed / UNITS_PER_YUAN,
                "disabled": self._disabled,
                "attempted": 0,
                "first_pass_attempted": 0,
                "deep_attempted": 0,
                "deep_valid_responses": 0,
                "fast_attempted": 0,
                "low_attempted": 0,
                "medium_attempted": 0,
                "fast_valid_responses": 0,
                "low_valid_responses": 0,
                "medium_valid_responses": 0,
                "valid_responses": 0,
                "invalid_responses": 0,
                **self._counts,
            }

    def _count(self, name: str) -> None:
        with self._lock:
            self._counts[name] += 1

    def _reserve(self, cost: int, allowance: SceneAllowance | None = None) -> bool:
        with self._lock:
            if self._disabled or monotonic() < self._blocked_until:
                self._counts["unavailable"] += 1
                return False
            if self._committed + cost > self._budget:
                self._counts["budget_skips"] += 1
                return False
            if allowance is not None:
                extra = max(0, allowance.committed + cost - allowance.limit)
                if allowance.closed or extra > self._unused_from_closed:
                    self._counts["scene_budget_skips"] += 1
                    return False
                if extra:
                    self._unused_from_closed -= extra
                    allowance.limit += extra
                    self._counts["shared_reservations"] += 1
                allowance.committed += cost
            self._committed += cost
            self._counts["attempted"] += 1
            return True

    def _settle(self, response: dict, cost: int, allowance: SceneAllowance | None = None) -> None:
        usage = response.get("usage")
        if not isinstance(usage, dict):
            return
        prompt, output = usage.get("prompt_tokens"), usage.get("completion_tokens")
        if type(prompt) is not int or type(output) is not int or prompt <= 0 or output < 0:
            return
        actual = prompt * self._model.input_price + output * self._model.output_price
        with self._lock:
            self._counts["reported_prompt_tokens"] += prompt
            self._counts["reported_completion_tokens"] += output
            self._committed += actual - cost
            if allowance is not None:
                allowance.committed += actual - cost
                if allowance.closed:
                    self._unused_from_closed = max(0, self._unused_from_closed + cost - actual)
            if actual > cost or self._committed >= self._budget:
                self._disabled = True

    def _status(self, status: int, retry_after: str | None) -> None:
        with self._lock:
            self._counts[f"http_{status}"] += 1
            if status in {401, 402, 403, 404}:
                self._disabled = True
            elif status == 429:
                delay = 10
                if retry_after and len(retry_after) <= 80:
                    if retry_after.isascii() and retry_after.isdecimal():
                        delay = max(1, int(retry_after))
                    else:
                        try:
                            delay = max(1, parsedate_to_datetime(retry_after).timestamp() - time())
                        except (OverflowError, TypeError, ValueError, OSError):
                            pass
                self._blocked_until = max(self._blocked_until, monotonic() + delay)

    def _request(self, payload: bytes, stop: float) -> dict | None:
        response = self._request_once(payload, stop)
        if response is not _RATE_LIMITED:
            return response
        # One recovery probe serves all scenes. An explicit 429 generated no completion.
        if not self._retry_gate.acquire(blocking=False):
            return None
        try:
            while True:
                with self._lock:
                    retry_at = self._blocked_until
                    if self._disabled or retry_at + MIN_REQUEST_SECONDS >= stop:
                        return None
                delay = retry_at - monotonic()
                if delay <= 0:
                    break
                sleep(delay)
            if stop - monotonic() < MIN_REQUEST_SECONDS:
                return None
            self._count("rate_limit_retries")
            response = self._request_once(payload, stop)
            return None if response is _RATE_LIMITED else response
        finally:
            self._retry_gate.release()

    def _request_once(self, payload: bytes, stop: float):
        timeout = stop - monotonic()
        if timeout <= 0:
            self._count("deadline_skips")
            return None
        endpoint = self._endpoint
        connection_kind = http.client.HTTPSConnection if endpoint.tls else http.client.HTTPConnection
        # Direct connection to the configured endpoint. HTTP response locations
        # and environment proxy settings never affect the destination.
        connection = connection_kind(endpoint.host, endpoint.port, timeout=timeout)
        try:
            connection.request("POST", endpoint.path, body=payload, headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            })
            remaining = stop - monotonic()
            if remaining <= 0:
                self._count("deadline_skips")
                return None
            if connection.sock is not None:
                connection.sock.settimeout(remaining)
            with connection.getresponse() as response:
                if response.status != 200:
                    self._status(response.status, response.getheader("Retry-After"))
                    return _RATE_LIMITED if response.status == 429 else None
                body = bytearray()
                while len(body) <= MAX_RESPONSE_BYTES:
                    remaining = stop - monotonic()
                    if remaining <= 0:
                        self._count("deadline_skips")
                        return None
                    if connection.sock is not None:
                        connection.sock.settimeout(remaining)
                    data = response.read1(min(16_384, MAX_RESPONSE_BYTES + 1 - len(body)))
                    if not data:
                        break
                    body.extend(data)
                if len(body) > MAX_RESPONSE_BYTES:
                    self._count("invalid_responses")
                    return None
                document = json.loads(body)
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            self._count("transport_errors")
            return None
        finally:
            connection.close()
        return document if isinstance(document, dict) else None

    def review(self, system: str, user: str, *, deadline: float,
               deliberate: bool = False, effort: str | None = None,
               max_output_tokens: int | None = None, allowance: SceneAllowance | None = None) -> dict | None:
        requested_effort = effort
        if requested_effort is None:
            requested_effort = "low" if deliberate else self._model.reasoning_effort
        if not isinstance(requested_effort, str) or requested_effort not in SUPPORTED_EFFORTS:
            self._count("unsupported_effort")
            return None
        if requested_effort == "none" and self.model_name in REQUIRES_THINKING:
            self._count("unsupported_effort")
            return None
        if self.model_name == "hy4-flash" and requested_effort == "none":
            # The gateway accepts "none" for this model without disabling thinking.
            requested_effort = "low"
        extended = deliberate or (effort is not None and requested_effort != "none")
        output_limit = DEEP_OUTPUT_TOKENS if extended else MAX_OUTPUT_TOKENS
        if max_output_tokens is not None:
            if type(max_output_tokens) is not int:
                self._count("invalid_output_limit")
                return None
            output_limit = min(MAX_EXPLICIT_OUTPUT_TOKENS, max(1, max_output_tokens))
        now = monotonic()
        stop = min(deadline, now + (DEEP_REQUEST_SECONDS if extended else MAX_REQUEST_SECONDS))
        if not stop - now >= MIN_REQUEST_SECONDS:
            self._count("deadline_skips")
            return None
        if len(system) + len(user) > MAX_INPUT_BYTES:
            self._count("oversized_inputs")
            return None
        if self._endpoint.deepseek and "json" not in system.casefold():
            system += "\nReturn one JSON object."
        payload = {
            "model": self.model_name,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0,
            "stream": False,
            "max_tokens": output_limit,
        }
        if self._endpoint.deepseek:
            payload["thinking"] = {"type": "disabled" if requested_effort == "none" else "enabled"}
            payload["response_format"] = {"type": "json_object"}
        payload["reasoning_effort"] = requested_effort
        try:
            encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except UnicodeEncodeError:
            self._count("invalid_inputs")
            return None
        if len(encoded) > MAX_INPUT_BYTES:
            self._count("oversized_inputs")
            return None
        cost = ((len(encoded) + CHAT_OVERHEAD_TOKENS) * self._model.input_price +
                output_limit * self._model.output_price)
        if not self._reserve(cost, allowance):
            return None
        self._count("deep_attempted" if deliberate else "first_pass_attempted")
        mode = "fast" if requested_effort == "none" else requested_effort
        self._count(f"{mode}_attempted")
        response = self._request(encoded, stop)
        if response is None:
            return None
        self._settle(response, cost, allowance)
        if monotonic() >= stop:
            self._count("deadline_skips")
            return None
        result = _model_json(response)
        self._count("valid_responses" if result is not None else "invalid_responses")
        if result is not None:
            self._count(f"{mode}_valid_responses")
            if deliberate:
                self._count("deep_valid_responses")
            return result
        choices = response.get("choices")
        if (isinstance(choices, list) and choices and isinstance(choices[0], dict)
                and choices[0].get("finish_reason") == "length"):
            self._count("truncated_responses")
            if (requested_effort != "none" and self.model_name in {
                    "deepseek-flash", "deepseek-v4.1-flash", "hy4"
            } and deadline - monotonic() >= 4):
                self._count("truncation_retries")
                return self.review(system, user, deadline=deadline, deliberate=deliberate, effort="none",
                                   max_output_tokens=MAX_OUTPUT_TOKENS, allowance=allowance)
        return result

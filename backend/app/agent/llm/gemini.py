"""GeminiProvider: Google Gemini through the official ``google-genai`` SDK.

Written and unit-tested against a fake client; the repository's tests never call the real API
(run ``scripts\\smoke_gemini.ps1`` yourself for that). Behaviour:

* model from ``GEMINI_MODEL``; JSON output (``response_mime_type = application/json``). A response
  *schema* is deliberately not sent: Gemini's schema dialect cannot express the free-form tool
  ``arguments`` object. The reply is validated by ``parse_step`` instead, and malformed output is
  retried once by the loop.
* a timeout on every call (SDK request timeout plus an outer ``asyncio.wait_for``); transient
  failures (429, 500, 502, 503, 504, timeouts) are retried up to 6 times with exponential backoff
  and jitter, each wait at most about 60 s; if the error carries a retry delay (``Retry-After`` or
  Google's ``RetryInfo``) the wait is at least that long; auth and bad-request errors are never
  retried;
* a minimum interval between live calls (default 4 s, ``GEMINI_MIN_INTERVAL``) shared by every
  provider instance in the process, so the free tier's per-minute limit is respected;
* token usage is logged and returned so the loop can audit it;
* the API key is never logged and never appears in an error message.

Data policy: this is the only place data leaves the machine for an LLM, and the loop gives it only
sanitized, fenced telemetry and tool results (SPEC section 9.2). Gemini's host is owned by the SDK's
transport, so it is not part of the egress allowlist; tests pin the SDK import to this one module.
"""

from __future__ import annotations

import asyncio
import logging
import random
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any

from app.agent.llm.base import LLMError, LLMOutputError, LLMReply, LLMRequest, LLMUsage

logger = logging.getLogger("threatdrishti.llm.gemini")

MAX_OUTPUT_TOKENS = 4096
DEFAULT_MAX_RETRIES = 6
DEFAULT_MIN_INTERVAL = 4.0
BACKOFF_BASE = 2.0
MAX_BACKOFF = 60.0
MAX_SERVER_HINT = 300.0  # never wait longer than this because a server asked us to
_TRANSIENT_STATUS = frozenset({408, 429, 500, 502, 503, 504})
_TRANSIENT_NAMES = ("timeout", "unavailable", "servererror", "resourceexhausted", "connect")


def _status_of(exc: BaseException) -> int | None:
    for attr in ("code", "status_code", "status"):
        value = getattr(exc, attr, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


_DELAY = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s)?\s*$", re.IGNORECASE)


def _seconds(value: Any) -> float | None:
    """``"27s"``, ``"1.5s"``, ``"250ms"``, ``12`` -> seconds; anything else -> None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value) if value >= 0 else None
    if isinstance(value, str):
        match = _DELAY.match(value)
        if match:
            amount = float(match.group(1))
            return amount / 1000 if (match.group(2) or "s").lower() == "ms" else amount
    return None


def _find_retry_delay(node: Any) -> float | None:
    """Look for Google's RetryInfo (``retryDelay``) anywhere inside the error details."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("retryDelay", "retry_delay"):
                found = _seconds(value)
                if found is not None:
                    return found
            found = _find_retry_delay(value)
            if found is not None:
                return found
    elif isinstance(node, list | tuple):
        for item in node:
            found = _find_retry_delay(item)
            if found is not None:
                return found
    return None


def retry_delay_of(exc: BaseException) -> float | None:
    """Seconds the server asked us to wait (Retry-After header or RetryInfo), if it said."""
    headers = getattr(getattr(exc, "response", None), "headers", None)
    if headers is not None:
        try:
            value = headers.get("retry-after") or headers.get("Retry-After")
        except Exception:  # noqa: BLE001 - odd header objects must not break retrying
            value = None
        found = _seconds(value)
        if found is not None:
            return found
    return _find_retry_delay(getattr(exc, "details", None))


class Pacer:
    """Keeps at least ``interval`` seconds between the starts of live calls (process-wide)."""

    def __init__(self) -> None:
        self._last: float | None = None
        self._lock: asyncio.Lock | None = None

    async def wait(
        self,
        interval: float,
        sleep: Callable[[float], Awaitable[None]],
        clock: Callable[[], float],
    ) -> float:
        """Sleep until the interval since the previous call has passed; returns the time slept."""
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            waited = 0.0
            if self._last is not None and interval > 0:
                remaining = self._last + interval - clock()
                if remaining > 0:
                    await sleep(remaining)
                    waited = remaining
            self._last = clock()
            return waited


_SHARED_PACER = Pacer()


def is_transient(exc: BaseException) -> bool:
    status = _status_of(exc)
    if status is not None:
        return status in _TRANSIENT_STATUS
    name = type(exc).__name__.lower()
    return isinstance(exc, TimeoutError) or any(part in name for part in _TRANSIENT_NAMES)


class GeminiProvider:
    name = "gemini"

    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        timeout_s: float = 60.0,
        max_retries: int = DEFAULT_MAX_RETRIES,
        min_interval: float = DEFAULT_MIN_INTERVAL,
        client: Any | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        jitter: Callable[[], float] = random.random,
        pacer: Pacer | None = None,
    ) -> None:
        if not model:
            raise ValueError("a Gemini model name is required")
        self.model = model
        self._api_key = api_key
        self._timeout_s = timeout_s
        self._max_retries = max_retries
        self._client = client
        self._sleep = sleep
        self._clock = clock
        self._jitter = jitter  # 0..1; a fraction of the backoff is added on top
        self._min_interval = max(0.0, min_interval)
        self._pacer = pacer or _SHARED_PACER

    # ------------------------------------------------------------------ client

    def _get_client(self) -> Any:
        if self._client is None:
            if not self._api_key:
                raise LLMError("GEMINI_API_KEY is not set")
            try:
                from google import genai
                from google.genai import types
            except ImportError as exc:  # pragma: no cover - depends on the environment
                raise LLMError("the google-genai package is not installed") from exc
            self._client = genai.Client(
                api_key=self._api_key,
                http_options=types.HttpOptions(timeout=int(self._timeout_s * 1000)),
            )
        return self._client

    def _config(self, request: LLMRequest) -> dict[str, Any]:
        return {
            "system_instruction": request.system,
            "response_mime_type": "application/json",
            "temperature": 0.0,
            "max_output_tokens": MAX_OUTPUT_TOKENS,
        }

    @staticmethod
    def _contents(request: LLMRequest) -> str:
        if request.repair_note:
            note = request.repair_note
            return (
                f"{request.user}\n\n[Your previous reply was rejected: {note}. "
                "Reply again with valid JSON only.]"
            )
        return request.user

    # ------------------------------------------------------------------ generate

    async def generate(self, request: LLMRequest) -> LLMReply:
        client = self._get_client()
        last = "no attempt made"
        for attempt in range(self._max_retries + 1):
            await self._pacer.wait(self._min_interval, self._sleep, self._clock)
            try:
                response = await asyncio.wait_for(
                    asyncio.to_thread(
                        client.models.generate_content,
                        model=self.model,
                        contents=self._contents(request),
                        config=self._config(request),
                    ),
                    timeout=self._timeout_s + 5,
                )
            except Exception as exc:  # noqa: BLE001 - classify, then re-raise as LLMError
                transient = is_transient(exc)
                last = f"{type(exc).__name__}" + (
                    f" (HTTP {_status_of(exc)})" if _status_of(exc) else ""
                )
                if not transient or attempt >= self._max_retries:
                    raise LLMError(f"Gemini request failed: {last}") from None
                delay = self._backoff(attempt, retry_delay_of(exc))
                logger.warning(
                    "Gemini call failed (%s); retry %d of %d in %.0fs",
                    last,
                    attempt + 1,
                    self._max_retries,
                    delay,
                )
                await self._sleep(delay)
                continue
            return self._reply(response)
        raise LLMError(f"Gemini request failed: {last}")  # pragma: no cover

    def _backoff(self, attempt: int, hinted: float | None) -> float:
        """Exponential backoff with jitter (at most ~60 s), never shorter than a server hint."""
        base = min(BACKOFF_BASE * 2**attempt, MAX_BACKOFF)
        delay = min(base * (1 + 0.25 * self._jitter()), MAX_BACKOFF)
        if hinted is not None:
            delay = max(delay, min(hinted, MAX_SERVER_HINT))
        return delay

    def _reply(self, response: Any) -> LLMReply:
        usage = self._usage(response)
        if usage is not None:
            logger.info(
                "gemini usage model=%s input_tokens=%s output_tokens=%s total_tokens=%s",
                self.model,
                usage.input_tokens,
                usage.output_tokens,
                usage.total_tokens,
            )
        text = getattr(response, "text", None)
        if not isinstance(text, str) or not text.strip():
            reason = getattr(getattr(response, "prompt_feedback", None), "block_reason", None)
            raise LLMOutputError(
                f"Gemini returned no text{f' (blocked: {reason})' if reason else ''}"
            )
        return LLMReply(text=text, model=self.model, usage=usage)

    @staticmethod
    def _usage(response: Any) -> LLMUsage | None:
        meta = getattr(response, "usage_metadata", None)
        if meta is None:
            return None

        def number(name: str) -> int | None:
            value = getattr(meta, name, None)
            return value if isinstance(value, int) and not isinstance(value, bool) else None

        return LLMUsage(
            number("prompt_token_count"),
            number("candidates_token_count"),
            number("total_token_count"),
        )

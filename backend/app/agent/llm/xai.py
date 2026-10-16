"""XaiProvider: xAI (Grok) through the official ``openai`` SDK and xAI's OpenAI-compatible API.

Written and unit-tested against a fake client; the repository's tests never call the real API
(run ``scripts\\smoke_xai.ps1`` yourself for that). It mirrors ``GeminiProvider``:

* base URL ``https://api.x.ai/v1`` (fixed in code; ``OPENAI_BASE_URL`` and friends are not read) and
  the Chat Completions endpoint, which xAI documents as a supported (legacy) endpoint next to its
  newer Responses API. Model from ``XAI_MODEL`` (xAI's current model ids are listed at
  https://docs.x.ai/docs/models). JSON output is requested with ``response_format = json_object``;
  a response *schema* is deliberately not sent, for the same reason as for Gemini (the free-form
  tool ``arguments`` object). The reply is validated by ``parse_step`` in the loop, and malformed
  output is retried once there;
* a timeout on every call (SDK request timeout plus an outer ``asyncio.wait_for``); transient
  failures (408, 429, 500, 502, 503, 504, timeouts, connection errors) are retried up to
  ``XAI_MAX_RETRIES`` times with exponential backoff and jitter, each wait at most about 60 s;
  if the response carries ``Retry-After`` (seconds or a date) or ``retry-after-ms`` the wait is
  at least that long; auth and bad-request errors are never retried. The SDK's own retries are
  switched off so this is the only retry loop;
* a minimum interval between live calls (``XAI_MIN_INTERVAL``) shared by every XaiProvider in the
  process;
* token usage is logged and returned so the loop can audit it;
* the API key is never logged and never appears in an error message: errors carry only the exception
  class and HTTP status, never the SDK's message text.

Data policy: together with ``gemini.py`` this is the only place data leaves the machine for an LLM,
and the loop gives it only sanitized, fenced telemetry and tool results (SPEC section 9.2). The
``openai`` SDK (which brings its own HTTP transport) may be imported in this module only; tests pin
that.
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from app.agent.llm.base import LLMError, LLMOutputError, LLMReply, LLMRequest, LLMUsage
from app.agent.llm.gemini import BACKOFF_BASE, MAX_BACKOFF, MAX_SERVER_HINT, Pacer, is_transient

logger = logging.getLogger("threatdrishti.llm.xai")

BASE_URL = "https://api.x.ai/v1"
# Room for a reasoning model's hidden thinking as well as the JSON step.
MAX_OUTPUT_TOKENS = 8192
DEFAULT_MAX_RETRIES = 6
DEFAULT_MIN_INTERVAL = 1.0

_SHARED_PACER = Pacer()


def _status_of(exc: BaseException) -> int | None:
    value = getattr(exc, "status_code", None)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def retry_delay_of(exc: BaseException) -> float | None:
    """Seconds the server asked us to wait (retry-after-ms, or Retry-After as seconds or a date)."""
    headers = getattr(getattr(exc, "response", None), "headers", None)
    if headers is None:
        return None

    def header(name: str) -> str | None:
        canonical = "-".join(part.capitalize() for part in name.split("-"))
        for candidate in (name, canonical):  # real header objects ignore case; plain dicts do not
            try:
                value = headers.get(candidate)
            except Exception:  # noqa: BLE001 - odd header objects must not break retrying
                return None
            if isinstance(value, str):
                return value
        return None

    millis = header("retry-after-ms")
    if millis is not None:
        try:
            return max(0.0, float(millis) / 1000)
        except ValueError:
            pass
    value = header("retry-after")
    if value is None:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - datetime.now(UTC)).total_seconds())


class XaiProvider:
    name = "xai"

    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        timeout_s: float = 120.0,
        max_retries: int = DEFAULT_MAX_RETRIES,
        min_interval: float = DEFAULT_MIN_INTERVAL,
        client: Any | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        jitter: Callable[[], float] = random.random,
        pacer: Pacer | None = None,
    ) -> None:
        if not model:
            raise ValueError("an xAI model name is required")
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
                raise LLMError("XAI_API_KEY is not set")
            try:
                from openai import AsyncOpenAI
            except ImportError as exc:  # pragma: no cover - depends on the environment
                raise LLMError("the openai package is not installed") from exc
            self._client = AsyncOpenAI(
                api_key=self._api_key,
                base_url=BASE_URL,
                timeout=self._timeout_s,
                max_retries=0,  # the retry loop below is the only one
            )
        return self._client

    @staticmethod
    def _user_text(request: LLMRequest) -> str:
        if request.repair_note:
            return (
                f"{request.user}\n\n[Your previous reply was rejected: {request.repair_note}. "
                "Reply again with valid JSON only.]"
            )
        return request.user

    def _arguments(self, request: LLMRequest) -> dict[str, Any]:
        return {
            "model": self.model,
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": self._user_text(request)},
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.0,
            "max_completion_tokens": MAX_OUTPUT_TOKENS,
        }

    # ------------------------------------------------------------------ generate

    async def generate(self, request: LLMRequest) -> LLMReply:
        client = self._get_client()
        last = "no attempt made"
        for attempt in range(self._max_retries + 1):
            await self._pacer.wait(self._min_interval, self._sleep, self._clock)
            try:
                response = await asyncio.wait_for(
                    client.chat.completions.create(**self._arguments(request)),
                    timeout=self._timeout_s + 5,
                )
            except Exception as exc:  # noqa: BLE001 - classify, then re-raise as LLMError
                transient = is_transient(exc)
                last = f"{type(exc).__name__}" + (
                    f" (HTTP {_status_of(exc)})" if _status_of(exc) else ""
                )
                if not transient or attempt >= self._max_retries:
                    raise LLMError(f"xAI request failed: {last}") from None
                delay = self._backoff(attempt, retry_delay_of(exc))
                logger.warning(
                    "xAI call failed (%s); retry %d of %d in %.0fs",
                    last,
                    attempt + 1,
                    self._max_retries,
                    delay,
                )
                await self._sleep(delay)
                continue
            return self._reply(response)
        raise LLMError(f"xAI request failed: {last}")  # pragma: no cover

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
                "xai usage model=%s input_tokens=%s output_tokens=%s total_tokens=%s",
                self.model,
                usage.input_tokens,
                usage.output_tokens,
                usage.total_tokens,
            )
        choices = getattr(response, "choices", None)
        message = getattr(choices[0], "message", None) if choices else None
        text = getattr(message, "content", None)
        if not isinstance(text, str) or not text.strip():
            reason = getattr(choices[0], "finish_reason", None) if choices else None
            raise LLMOutputError(
                f"xAI returned no text{f' (finish reason: {reason})' if reason else ''}"
            )
        return LLMReply(text=text, model=self.model, usage=usage)

    @staticmethod
    def _usage(response: Any) -> LLMUsage | None:
        meta = getattr(response, "usage", None)
        if meta is None:
            return None

        def number(name: str) -> int | None:
            value = getattr(meta, name, None)
            return value if isinstance(value, int) and not isinstance(value, bool) else None

        return LLMUsage(
            number("prompt_tokens"), number("completion_tokens"), number("total_tokens")
        )

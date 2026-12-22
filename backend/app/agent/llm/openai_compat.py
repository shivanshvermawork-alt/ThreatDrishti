"""OpenAICompatibleProvider: one class for vendors whose API speaks OpenAI's Chat Completions.

``XaiProvider`` (xAI / Grok, ``xai.py``) and ``GroqProvider`` (Groq, ``groq.py``) are thin
subclasses:
each only names its vendor, its fixed base URL, its API-key setting and its own shared pacer. All
behaviour lives here, so the two cannot drift apart. This is the ONLY module that imports the
``openai`` SDK (a test pins that); the SDK brings its own HTTP transport, which is why the vendors'
hosts are not in the egress allowlist.

Written and unit-tested against a fake client; the repository's tests never call a real API. It
mirrors ``GeminiProvider``:

* the base URL is a class attribute of the vendor subclass, fixed in code. It is passed to the SDK
  explicitly, so ``OPENAI_BASE_URL`` (or any other environment variable) cannot redirect the calls,
  and there is no constructor argument for it. The endpoint is Chat Completions with
  ``response_format = json_object``; a response *schema* is deliberately not sent, for the same
  reason as for Gemini (the free-form tool ``arguments`` object), and the model is never given
  native
  tools: it proposes tool calls in its JSON reply and the loop decides. The reply is validated by
  ``parse_step`` in the loop, and malformed output is retried once there;
* a timeout on every call (SDK request timeout plus an outer ``asyncio.wait_for``); transient
  failures (408, 429, 500, 502, 503, 504, timeouts, connection errors) are retried up to
  ``max_retries`` times with exponential backoff and jitter, each wait at most about 60 s; the wait
  is at least what the server asked for: ``retry-after-ms`` or ``Retry-After`` (seconds or a date),
  or, failing a header, a "try again in 7.66s" hint in the error message (only the number is used,
  the text is never logged); auth and bad-request errors are never retried. The SDK's own retries
  are switched off so this is the only retry loop;
* a minimum interval between live calls shared by every instance of the same vendor class in the
  process (each vendor class has its own ``Pacer``);
* token usage is logged and returned so the loop can audit it;
* the API key is never logged and never appears in an error message: errors carry only the
  exception class and HTTP status, never the SDK's message text (which can echo a key).

Data policy: together with ``gemini.py`` this is the only place data leaves the machine for an LLM,
and the loop gives it only sanitized, fenced telemetry and tool results (SPEC section 9.2).
"""

from __future__ import annotations

import asyncio
import logging
import random
import re
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, ClassVar

from app.agent.llm.base import LLMError, LLMOutputError, LLMReply, LLMRequest, LLMUsage
from app.agent.llm.gemini import BACKOFF_BASE, MAX_BACKOFF, MAX_SERVER_HINT, Pacer, is_transient

# Room for a reasoning model's hidden thinking as well as the JSON step.
MAX_OUTPUT_TOKENS = 8192
DEFAULT_MAX_RETRIES = 6

_UNIT_SECONDS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}
_TRY_AGAIN = re.compile(r"try again in\s+((?:\d+(?:\.\d+)?(?:ms|h|m|s))+)", re.IGNORECASE)
_PART = re.compile(r"(\d+(?:\.\d+)?)(ms|h|m|s)", re.IGNORECASE)


def _status_of(exc: BaseException) -> int | None:
    value = getattr(exc, "status_code", None)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _header_delay(exc: BaseException) -> float | None:
    """``retry-after-ms`` or ``Retry-After`` (seconds or an HTTP date) of the error response."""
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


def _message_delay(exc: BaseException) -> float | None:
    """The wait a rate-limit message names ("Please try again in 7.66s" / "1m30.5s" / "850ms")."""
    body = getattr(exc, "body", None)
    inner = body.get("error") if isinstance(body, dict) else None
    texts = [
        inner.get("message") if isinstance(inner, dict) else None,
        getattr(exc, "message", None),
    ]
    for text in texts:
        if not isinstance(text, str):
            continue
        match = _TRY_AGAIN.search(text)
        if match:
            return sum(
                float(amount) * _UNIT_SECONDS[unit.lower()]
                for amount, unit in _PART.findall(match.group(1))
            )
    return None


def retry_delay_of(exc: BaseException) -> float | None:
    """Seconds the server asked us to wait: a retry header first, else a hint in the message."""
    header = _header_delay(exc)
    if header is not None:
        return header
    return _message_delay(exc)


class OpenAICompatibleProvider:
    """Base class: subclasses set ``name``, ``vendor``, ``base_url``, ``key_name`` and a pacer."""

    name: ClassVar[str]
    vendor: ClassVar[str]  # for messages, e.g. "xAI"
    base_url: ClassVar[str]  # fixed in code; never read from the environment
    key_name: ClassVar[str]  # the setting named in "... is not set", e.g. "XAI_API_KEY"
    default_min_interval: ClassVar[float] = 1.0
    logger: ClassVar[logging.Logger]
    _shared_pacer: ClassVar[Pacer]

    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        timeout_s: float = 120.0,
        max_retries: int = DEFAULT_MAX_RETRIES,
        min_interval: float | None = None,
        client: Any | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        jitter: Callable[[], float] = random.random,
        pacer: Pacer | None = None,
    ) -> None:
        if not model:
            raise ValueError(f"a {self.vendor} model name is required")
        self.model = model
        self._api_key = api_key
        self._timeout_s = timeout_s
        self._max_retries = max_retries
        self._client = client
        self._sleep = sleep
        self._clock = clock
        self._jitter = jitter  # 0..1; a fraction of the backoff is added on top
        self._min_interval = max(
            0.0, self.default_min_interval if min_interval is None else min_interval
        )
        self._pacer = pacer or self._shared_pacer

    # ------------------------------------------------------------------ client

    def _get_client(self) -> Any:
        if self._client is None:
            if not self._api_key:
                raise LLMError(f"{self.key_name} is not set")
            try:
                from openai import AsyncOpenAI
            except ImportError as exc:  # pragma: no cover - depends on the environment
                raise LLMError("the openai package is not installed") from exc
            self._client = AsyncOpenAI(
                api_key=self._api_key,
                base_url=self.base_url,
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
                    raise LLMError(f"{self.vendor} request failed: {last}") from None
                delay = self._backoff(attempt, retry_delay_of(exc))
                self.logger.warning(
                    "%s call failed (%s); retry %d of %d in %.0fs",
                    self.vendor,
                    last,
                    attempt + 1,
                    self._max_retries,
                    delay,
                )
                await self._sleep(delay)
                continue
            return self._reply(response)
        raise LLMError(f"{self.vendor} request failed: {last}")  # pragma: no cover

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
            self.logger.info(
                "%s usage model=%s input_tokens=%s output_tokens=%s total_tokens=%s",
                self.name,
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
            suffix = f" (finish reason: {reason})" if reason else ""
            raise LLMOutputError(f"{self.vendor} returned no text{suffix}")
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

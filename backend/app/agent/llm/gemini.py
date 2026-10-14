"""GeminiProvider: Google Gemini through the official ``google-genai`` SDK.

Written and unit-tested against a fake client; the repository's tests never call the real API
(run ``scripts\\smoke_gemini.ps1`` yourself for that). Behaviour:

* model from ``GEMINI_MODEL``; JSON output (``response_mime_type = application/json``). A response
  *schema* is deliberately not sent: Gemini's schema dialect cannot express the free-form tool
  ``arguments`` object. The reply is validated by ``parse_step`` instead, and malformed output is
  retried once by the loop.
* a timeout on every call (SDK request timeout plus an outer ``asyncio.wait_for``), exponential
  backoff for transient failures (429/5xx/timeouts), no retry for auth or request errors;
* token usage is logged and returned so the loop can audit it;
* the API key is never logged and never appears in an error message.

Data policy: this is the only place data leaves the machine for an LLM, and the loop gives it only
sanitized, fenced telemetry and tool results (SPEC section 9.2). Gemini's host is owned by the SDK's
transport, so it is not part of the egress allowlist; tests pin the SDK import to this one module.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from app.agent.llm.base import LLMError, LLMOutputError, LLMReply, LLMRequest, LLMUsage

logger = logging.getLogger("threatdrishti.llm.gemini")

MAX_OUTPUT_TOKENS = 4096
_TRANSIENT_STATUS = frozenset({408, 429, 500, 502, 503, 504})
_TRANSIENT_NAMES = ("timeout", "unavailable", "servererror", "resourceexhausted", "connect")


def _status_of(exc: BaseException) -> int | None:
    for attr in ("code", "status_code", "status"):
        value = getattr(exc, attr, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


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
        max_retries: int = 2,
        client: Any | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if not model:
            raise ValueError("a Gemini model name is required")
        self.model = model
        self._api_key = api_key
        self._timeout_s = timeout_s
        self._max_retries = max_retries
        self._client = client
        self._sleep = sleep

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
                delay = min(2.0 * 2**attempt, 30.0)
                logger.warning(
                    "Gemini call failed (%s); retry %d in %.0fs", last, attempt + 1, delay
                )
                await self._sleep(delay)
                continue
            return self._reply(response)
        raise LLMError(f"Gemini request failed: {last}")  # pragma: no cover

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

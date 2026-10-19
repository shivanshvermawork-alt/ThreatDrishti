"""XaiProvider: xAI (Grok) through xAI's OpenAI-compatible API.

All behaviour (timeouts, retries with backoff and jitter, ``Retry-After``, pacing, token usage, the
key never in a log or an error) lives in ``openai_compat.OpenAICompatibleProvider``, shared with
``GroqProvider``. This module only names the vendor: base URL ``https://api.x.ai/v1`` (fixed in
code),
the ``XAI_API_KEY`` setting, and xAI's own process-wide pacer. xAI documents Chat Completions as a
supported (legacy) endpoint next to its newer Responses API; model ids are listed at
https://docs.x.ai/docs/models. Written and unit-tested against a fake client; run
``scripts/smoke_xai.ps1`` yourself for a real call.
"""

from __future__ import annotations

import logging
from typing import ClassVar

from app.agent.llm.gemini import Pacer
from app.agent.llm.openai_compat import (  # noqa: F401 - re-exported for callers and tests
    DEFAULT_MAX_RETRIES,
    MAX_OUTPUT_TOKENS,
    OpenAICompatibleProvider,
    retry_delay_of,
)

BASE_URL = "https://api.x.ai/v1"
DEFAULT_MIN_INTERVAL = 1.0

_SHARED_PACER = Pacer()


class XaiProvider(OpenAICompatibleProvider):
    name: ClassVar[str] = "xai"
    vendor: ClassVar[str] = "xAI"
    base_url: ClassVar[str] = BASE_URL
    key_name: ClassVar[str] = "XAI_API_KEY"
    default_min_interval: ClassVar[float] = DEFAULT_MIN_INTERVAL
    logger: ClassVar[logging.Logger] = logging.getLogger("threatdrishti.llm.xai")
    _shared_pacer: ClassVar[Pacer] = _SHARED_PACER

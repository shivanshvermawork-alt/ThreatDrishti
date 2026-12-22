"""GroqProvider: Groq through its OpenAI-compatible API.

All behaviour lives in ``openai_compat.OpenAICompatibleProvider`` (shared with ``XaiProvider``).
This module only names the vendor: base URL ``https://api.groq.com/openai/v1`` (fixed in code), the
``GROQ_API_KEY`` setting, and Groq's own process-wide pacer.

Groq specifics (from its documentation, 2026-10-19):

* JSON object mode (``response_format = json_object``) works with every model and needs the prompt
  to ask for JSON, which the agent prompt does. Strict ``json_schema`` outputs exist only for a few
  models and are not used; the model is never given native tools (it proposes tool calls in its
  JSON reply), so tool-use support of a model does not matter here;
* ``temperature = 0`` is accepted (Groq converts it to a tiny positive value);
* a 429 carries ``retry-after`` (seconds). Groq's limits are per minute (tokens) and per day
  (requests), so waits can be long: the provider honours the header, or a "try again in ..." hint
  in the message, up to 300 s;
* model ids: https://console.groq.com/docs/models.

Written and unit-tested against a fake client; run ``scripts/smoke_groq.ps1`` yourself for a real
call.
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

BASE_URL = "https://api.groq.com/openai/v1"
# Groq's free tier limits tokens per minute; a short pause between calls avoids many 429s.
DEFAULT_MIN_INTERVAL = 2.0

_SHARED_PACER = Pacer()


class GroqProvider(OpenAICompatibleProvider):
    name: ClassVar[str] = "groq"
    vendor: ClassVar[str] = "Groq"
    base_url: ClassVar[str] = BASE_URL
    key_name: ClassVar[str] = "GROQ_API_KEY"
    default_min_interval: ClassVar[float] = DEFAULT_MIN_INTERVAL
    logger: ClassVar[logging.Logger] = logging.getLogger("threatdrishti.llm.groq")
    _shared_pacer: ClassVar[Pacer] = _SHARED_PACER

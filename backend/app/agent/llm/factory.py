"""Pick the provider named by ``LLM_PROVIDER``."""

from __future__ import annotations

from typing import Any

from app.agent.llm.base import LLMProvider
from app.agent.llm.gemini import GeminiProvider
from app.agent.llm.groq import GroqProvider
from app.agent.llm.mock import MockProvider
from app.agent.llm.xai import XaiProvider
from app.config import Settings


def make_provider(
    settings: Settings,
    *,
    name: str | None = None,
    gemini_client: Any | None = None,
    xai_client: Any | None = None,
    groq_client: Any | None = None,
) -> LLMProvider:
    chosen = name or settings.llm_provider
    if chosen == "mock":
        return MockProvider()
    if chosen == "gemini":
        return GeminiProvider(
            settings.gemini_api_key.get_secret_value(),
            settings.gemini_model,
            timeout_s=settings.gemini_timeout_seconds,
            max_retries=settings.gemini_max_retries,
            min_interval=settings.gemini_min_interval,
            client=gemini_client,
        )
    if chosen == "xai":
        return XaiProvider(
            settings.xai_api_key.get_secret_value(),
            settings.xai_model,
            timeout_s=settings.xai_timeout_seconds,
            max_retries=settings.xai_max_retries,
            min_interval=settings.xai_min_interval,
            client=xai_client,
        )
    if chosen == "groq":
        return GroqProvider(
            settings.groq_api_key.get_secret_value(),
            settings.groq_model,
            timeout_s=settings.groq_timeout_seconds,
            max_retries=settings.groq_max_retries,
            min_interval=settings.groq_min_interval,
            client=groq_client,
        )
    raise ValueError(f"unknown LLM provider {chosen!r}; expected 'mock', 'gemini', 'xai' or 'groq'")

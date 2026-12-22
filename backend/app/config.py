"""Runtime configuration, loaded from environment variables / the repo-root .env file."""

from __future__ import annotations

import re
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]

# Pinned by the "key" field in extension/manifest.json, so it is identical on every machine.
EXTENSION_ORIGIN = "chrome-extension://jobgkjliebahfknejfcfapcgimfhcpdp"

# Any port on loopback is always acceptable as a WebSocket origin (dev tools, tests). REST/CORS is
# stricter: only the extension origin(s) (see ``Settings.cors_origins``).
LOCALHOST_ORIGIN_REGEX = r"^http://(localhost|127\.0\.0\.1)(:\d{1,5})?$"
_LOCALHOST_ORIGIN = re.compile(LOCALHOST_ORIGIN_REGEX)

MIN_JWT_SECRET_LENGTH = 32
MIN_API_TOKEN_LENGTH = 24
EXTENSION_ORIGIN_PREFIX = "chrome-extension://"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=REPO_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # LLM (used from Phase 3)
    llm_provider: Literal["mock", "gemini", "xai", "groq"] = "mock"
    gemini_api_key: SecretStr = SecretStr("")
    gemini_model: str = "gemini-2.5-flash"
    gemini_timeout_seconds: float = Field(default=60.0, ge=5.0, le=300.0)
    gemini_max_retries: int = Field(default=6, ge=0, le=10)
    # Minimum seconds between live Gemini calls (free-tier per-minute limits); GEMINI_MIN_INTERVAL.
    gemini_min_interval: float = Field(default=4.0, ge=0.0, le=120.0)
    # xAI (Grok) through its OpenAI-compatible API; see app/agent/llm/xai.py.
    xai_api_key: SecretStr = SecretStr("")
    xai_model: str = "grok-4.7"
    xai_timeout_seconds: float = Field(default=120.0, ge=5.0, le=600.0)
    xai_max_retries: int = Field(default=6, ge=0, le=10)
    xai_min_interval: float = Field(default=1.0, ge=0.0, le=120.0)
    # Groq through its OpenAI-compatible API; see app/agent/llm/groq.py.
    groq_api_key: SecretStr = SecretStr("")
    groq_model: str = "llama-3.3-70b-versatile"
    groq_timeout_seconds: float = Field(default=60.0, ge=5.0, le=600.0)
    groq_max_retries: int = Field(default=6, ge=0, le=10)
    groq_min_interval: float = Field(default=2.0, ge=0.0, le=120.0)

    # Agent (Phase 4). When enabled, in-scope telemetry arriving on the WebSocket starts one agent
    # run per session at a time. Off in tests unless a test turns it on.
    agent_enabled: bool = True
    nvd_api_key: SecretStr = SecretStr("")

    # Recon tools (Phase 3): "fixture" reads evaluation/fixtures only; "live" calls the approved
    # third-party APIs (never the target).
    recon_mode: Literal["fixture", "live"] = "fixture"
    # Fixture mode only: which evaluation/fixtures/<target>/ the recon tools read (for demos).
    recon_fixture_target: str | None = None
    shodan_api_key: SecretStr = SecretStr("")
    censys_api_id: SecretStr = SecretStr("")
    censys_api_secret: SecretStr = SecretStr("")

    # Auth
    jwt_secret: SecretStr = SecretStr("")
    session_ttl_seconds: int = Field(default=1800, ge=60, le=86_400)
    # Static bearer token for the REST API (Phase 5). It is the "pairing token" the user pastes into
    # the extension once; it is required for POST /api/session and accepted on every other REST
    # endpoint. If empty, a random one is created once and kept in ``api_token_file``.
    api_token: SecretStr = SecretStr("")
    api_token_file: Path = REPO_ROOT / ".api_token"

    # Name printed as "reporter" in exported advisories (empty = "not specified").
    # One-time pairing codes (Item 4): a short code instead of pasting the long token.
    pairing_enabled: bool = True
    reporter_name: str = Field(default="", max_length=200)

    # Storage
    database_url: str = "sqlite:///./threat_drishti.db"

    # Origins allowed for CORS and for the WebSocket Origin check
    allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [EXTENSION_ORIGIN, "http://localhost:8000", "http://127.0.0.1:8000"]
    )

    # WebSocket behaviour
    heartbeat_interval_seconds: int = Field(default=20, ge=1)
    ws_idle_timeout_seconds: int = Field(default=90, ge=5)
    ws_max_message_bytes: int = Field(default=256 * 1024, ge=1024)

    # Set when JWT_SECRET was empty and a throwaway secret was generated.
    jwt_secret_is_ephemeral: bool = Field(default=False, exclude=True)

    @property
    def cors_origins(self) -> list[str]:
        """Origins allowed by CORS: browser-extension origins only (never web pages)."""
        return [o for o in self.allowed_origins if o.startswith(EXTENSION_ORIGIN_PREFIX)]

    @field_validator("recon_fixture_target", mode="before")
    @classmethod
    def _blank_target_is_none(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [part.strip().rstrip("/") for part in value.split(",") if part.strip()]
        return value

    @model_validator(mode="after")
    def _finalize(self) -> Settings:
        if not self.allowed_origins:
            self.allowed_origins = [EXTENSION_ORIGIN, "http://localhost:8000"]

        secret = self.jwt_secret.get_secret_value()
        if not secret:
            # Fail safe, not open: a random per-process secret. Tokens die with the process.
            self.jwt_secret = SecretStr(secrets.token_urlsafe(48))
            self.jwt_secret_is_ephemeral = True
        elif len(secret) < MIN_JWT_SECRET_LENGTH:
            raise ValueError(f"JWT_SECRET must be at least {MIN_JWT_SECRET_LENGTH} characters long")

        token = self.api_token.get_secret_value()
        if token and len(token) < MIN_API_TOKEN_LENGTH:
            raise ValueError(f"API_TOKEN must be at least {MIN_API_TOKEN_LENGTH} characters long")

        if self.llm_provider == "gemini" and not self.gemini_api_key.get_secret_value():
            raise ValueError(
                "LLM_PROVIDER=gemini requires GEMINI_API_KEY (or use LLM_PROVIDER=mock)"
            )
        if self.llm_provider == "xai" and not self.xai_api_key.get_secret_value():
            raise ValueError("LLM_PROVIDER=xai requires XAI_API_KEY (or use LLM_PROVIDER=mock)")
        if self.llm_provider == "groq" and not self.groq_api_key.get_secret_value():
            raise ValueError("LLM_PROVIDER=groq requires GROQ_API_KEY (or use LLM_PROVIDER=mock)")
        return self

    def is_origin_allowed(self, origin: str) -> bool:
        """True for the configured origins and for loopback http origins on any port."""
        normalized = origin.strip().rstrip("/")
        return normalized in self.allowed_origins or bool(_LOCALHOST_ORIGIN.match(normalized))


@lru_cache
def get_settings() -> Settings:
    return Settings()

"""Session tokens and sanitization of untrusted target telemetry."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

# --------------------------------------------------------------------------- JWT

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "threatdrishti-backend"
_REQUIRED_CLAIMS = ["exp", "iat", "sub", "sid", "iss"]


class TokenError(Exception):
    """The token is missing, malformed, tampered with or expired."""


class TokenExpiredError(TokenError):
    """The token was valid but has expired."""


@dataclass(frozen=True, slots=True)
class TokenClaims:
    project_id: str
    session_id: str
    issued_at: datetime
    expires_at: datetime


def create_session_token(
    project_id: str,
    session_id: str,
    secret: str,
    ttl_seconds: int,
    *,
    now: datetime | None = None,
) -> tuple[str, datetime]:
    """Sign a short-lived token. Returns ``(token, expires_at)``."""
    issued = (now or datetime.now(UTC)).replace(microsecond=0)
    expires = issued + timedelta(seconds=ttl_seconds)
    claims = {
        "iss": JWT_ISSUER,
        "sub": project_id,
        "sid": session_id,
        "iat": int(issued.timestamp()),
        "exp": int(expires.timestamp()),
    }
    return jwt.encode(claims, secret, algorithm=JWT_ALGORITHM), expires


def verify_token(token: str, secret: str) -> TokenClaims:
    """Verify signature, expiry, issuer and required claims. The algorithm is pinned."""
    try:
        decoded = jwt.decode(
            token,
            secret,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            options={"require": _REQUIRED_CLAIMS},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpiredError("token has expired") from exc
    except jwt.PyJWTError as exc:
        raise TokenError(f"invalid token: {exc.__class__.__name__}") from exc

    sid = decoded["sid"]
    if not isinstance(sid, str) or not sid:
        raise TokenError("invalid token: bad sid claim")
    return TokenClaims(
        project_id=decoded["sub"],
        session_id=sid,
        issued_at=datetime.fromtimestamp(decoded["iat"], UTC),
        expires_at=datetime.fromtimestamp(decoded["exp"], UTC),
    )


# --------------------------------------------------------------------------- sanitizer

FENCE_TAG = "untrusted_target_telemetry"
REDACTED = "[REDACTED]"
MAX_STRING_LENGTH = 4096

# Header names whose values must never be stored or shown to a model.
SENSITIVE_HEADERS = frozenset(
    {
        "cookie",
        "set-cookie",
        "set-cookie2",
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "www-authenticate",
    }
)

_SCRIPT_BLOCK = re.compile(r"<\s*script\b[^>]*>.*?<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL)
_SCRIPT_UNCLOSED = re.compile(r"<\s*script\b.*\Z", re.IGNORECASE | re.DOTALL)
_SCRIPT_CLOSE_TAG = re.compile(r"<\s*/\s*script\b[^>]*>?", re.IGNORECASE)
_FENCE_TAG = re.compile(rf"<\s*/?\s*{FENCE_TAG}[^>]*>?", re.IGNORECASE)
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SENSITIVE_LINE = re.compile(
    r"(?im)^(?P<name>\s*(?:cookie|set-cookie2?|authorization|proxy-authorization)\s*:)[ \t]*.*$"
)


def strip_script_tags(text: str) -> str:
    """Remove ``<script>`` elements entirely, contents included.

    Repeats until stable so that nested tricks like ``<scr<script></script>ipt>`` collapse
    instead of reassembling into a tag.
    """
    previous = None
    while previous != text:
        previous = text
        text = _SCRIPT_BLOCK.sub("", text)
    text = _SCRIPT_UNCLOSED.sub("", text)
    return _SCRIPT_CLOSE_TAG.sub("", text)


def _clean_string(value: str) -> str:
    value = _CONTROL_CHARS.sub("", value)
    value = strip_script_tags(value)
    value = _FENCE_TAG.sub("[removed-fence-tag]", value)
    value = _SENSITIVE_LINE.sub(lambda m: f"{m.group('name')} {REDACTED}", value)
    if len(value) > MAX_STRING_LENGTH:
        value = value[:MAX_STRING_LENGTH] + "...[truncated]"
    return value


def redact_headers(headers: Mapping[str, Any]) -> dict[str, str]:
    """Return a copy of ``headers`` with sensitive values replaced by ``[REDACTED]``."""
    cleaned: dict[str, str] = {}
    for name, value in headers.items():
        key = _clean_string(str(name))
        if str(name).strip().lower() in SENSITIVE_HEADERS:
            cleaned[key] = REDACTED
        else:
            cleaned[key] = _clean_string(str(value))
    return cleaned


def sanitize_telemetry(data: Any) -> Any:
    """Recursively sanitize telemetry into JSON-safe data.

    * values of any mapping under a ``headers`` key are redacted when the header name is sensitive;
    * strings lose control characters, ``<script>`` elements, fence-tag look-alikes and
      cookie/authorization lines, and are length-capped.
    """
    if isinstance(data, str):
        return _clean_string(data)
    if isinstance(data, Mapping):
        result: dict[str, Any] = {}
        for key, value in data.items():
            clean_key = _clean_string(str(key))
            if str(key).lower() == "headers" and isinstance(value, Mapping):
                result[clean_key] = redact_headers(value)
            else:
                result[clean_key] = sanitize_telemetry(value)
        return result
    if isinstance(data, list | tuple | set | frozenset):
        return [sanitize_telemetry(item) for item in data]
    if isinstance(data, bool) or data is None or isinstance(data, int | float):
        return data
    if isinstance(data, datetime):
        return data.isoformat()
    return _clean_string(str(data))


def wrap_untrusted_telemetry(data: Any) -> str:
    """Sanitize ``data`` and fence it for inclusion in an LLM prompt.

    The JSON dump additionally escapes ``<`` and ``>`` so the content can never contain a literal
    closing tag, whatever the regexes above missed.
    """
    body = json.dumps(sanitize_telemetry(data), ensure_ascii=True, indent=2, sort_keys=True)
    body = body.replace("<", "\\u003c").replace(">", "\\u003e")
    return f"<{FENCE_TAG}>\n{body}\n</{FENCE_TAG}>"

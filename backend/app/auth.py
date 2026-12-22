"""REST authentication (docs/SPEC.md section 9.4).

Every REST endpoint except ``GET /health`` sits behind one of two dependencies:

* ``require_api_token`` - the static pairing token only (``POST /api/session``,
  ``POST /api/projects``).
* ``require_auth``      - the pairing token, or a session JWT issued by ``POST /api/session``.
  A session token is bound to one project, so it can read and change that project only.

The token is compared in constant time. Failures are ``401`` with ``WWW-Authenticate: Bearer`` and
never say which part was wrong. ``backend/tests/test_rest_auth.py`` fails the build if a route is
added without one of these dependencies.
"""

from __future__ import annotations

import hmac
import logging
import secrets
from dataclasses import dataclass
from typing import Literal

from fastapi import HTTPException, Request, status

from app.config import MIN_API_TOKEN_LENGTH, Settings
from app.db import run_db
from app.pairing import device_token_valid
from app.security import TokenError, verify_token

logger = logging.getLogger("threatdrishti.auth")

# Routes that need no bearer token, each with its own guard:
#   /health            - liveness only, reveals no data;
#   /pair              - shows the one-time pairing code to the local user (loopback client and
#                        Host header, no Origin, never framed or cached);
#   /api/pair/redeem   - authenticates by the one-time code itself (extension origin only,
#                        rate-limited, locks out after a few wrong tries).
PUBLIC_PATHS = frozenset({"/health", "/pair", "/api/pair/redeem"})


@dataclass(frozen=True, slots=True)
class Principal:
    kind: Literal["api_token", "device", "session"]
    project_id: str | None = None
    session_id: str | None = None

    def can_access(self, project_id: str) -> bool:
        return self.kind in ("api_token", "device") or self.project_id == project_id


def resolve_api_token(settings: Settings) -> str:
    """The configured token, else the one persisted in ``api_token_file`` (created on first use)."""
    configured = settings.api_token.get_secret_value()
    if configured:
        return configured
    path = settings.api_token_file
    try:
        if path.is_file():
            existing = path.read_text(encoding="utf-8").strip()
            if len(existing) >= MIN_API_TOKEN_LENGTH:
                return existing
        token = secrets.token_urlsafe(32)
        path.write_text(token + "\n", encoding="utf-8")
        logger.warning(
            "API_TOKEN is empty: created a pairing token in %s. Paste its contents into the "
            "extension's Settings once. Set API_TOKEN in .env to choose your own.",
            path,
        )
        return token
    except OSError:
        logger.warning("API_TOKEN is empty and %s is not writable: using a per-process token", path)
        return secrets.token_urlsafe(32)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "missing or invalid bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _bearer(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def _is_api_token(request: Request, candidate: str) -> bool:
    expected: str = request.app.state.api_token
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


async def _is_device_token(request: Request, candidate: str) -> bool:
    return await run_db(device_token_valid, request.app.state.engine, candidate)


async def require_api_token(request: Request) -> Principal:
    """The static pairing token or a device token (never a session token)."""
    token = _bearer(request)
    if token is None:
        raise _unauthorized()
    if _is_api_token(request, token):
        return Principal("api_token")
    if await _is_device_token(request, token):
        return Principal("device")
    raise _unauthorized()


async def require_auth(request: Request) -> Principal:
    """The pairing token or a valid (unexpired) session JWT."""
    token = _bearer(request)
    if token is None:
        raise _unauthorized()
    if _is_api_token(request, token):
        return Principal("api_token")
    if await _is_device_token(request, token):
        return Principal("device")
    settings: Settings = request.app.state.settings
    try:
        claims = verify_token(token, settings.jwt_secret.get_secret_value())
    except TokenError:
        raise _unauthorized() from None
    return Principal("session", claims.project_id, claims.session_id)


def ensure_project_access(principal: Principal, project_id: str) -> None:
    """403 when a session token reaches for another project. The pairing token may access all."""
    if not principal.can_access(project_id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "token is not valid for this project")

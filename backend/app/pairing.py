"""One-time pairing codes (docs/SPEC.md section 13.4).

Instead of pasting a long token, the user types a short code that the backend shows in its console
and on a local-only ``/pair`` page. The code

* has 8 characters from an alphabet without look-alikes and is compared in constant time;
* expires after a few minutes and works exactly once;
* is rate-limited (attempts per minute) and locks everything out for a while after a few wrong
  tries, even for the correct code, so it cannot be guessed;
* is exchanged by the extension for a **device token** (random, stored only as a SHA-256 hash,
  with an expiry). The static pairing token of Phase 5 stays as the advanced path.

The manager is pure state with an injectable clock, so expiry and lockout are unit-tested.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import Engine, delete
from sqlalchemy.orm import Session

from app.models import DeviceToken

ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
CODE_LENGTH = 8
CODE_TTL_SECONDS = 300
MAX_FAILURES = 5
LOCKOUT_SECONDS = 300
MAX_ATTEMPTS_PER_MINUTE = 10
DEVICE_TOKEN_DAYS = 30


@dataclass(frozen=True, slots=True)
class RedeemResult:
    ok: bool
    reason: str  # "ok" | "wrong" | "expired" | "used" | "no_code" | "locked" | "rate_limited"
    retry_after: int = 0


def normalize(code: str) -> str:
    """Upper-case and drop spaces and dashes, so ``abcd-2345`` and ``ABCD 2345`` are the same."""
    return "".join(ch for ch in str(code).upper() if ch.isalnum())


def format_code(code: str) -> str:
    return f"{code[:4]}-{code[4:]}"


class PairingManager:
    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        ttl: int = CODE_TTL_SECONDS,
        max_failures: int = MAX_FAILURES,
        lockout: int = LOCKOUT_SECONDS,
        max_per_minute: int = MAX_ATTEMPTS_PER_MINUTE,
    ) -> None:
        self._clock = clock
        self._ttl = ttl
        self._max_failures = max_failures
        self._lockout = lockout
        self._max_per_minute = max_per_minute
        self._lock = threading.Lock()
        self._code: str | None = None
        self._expires = 0.0
        self._used = False
        self._failures = 0
        self._locked_until = 0.0
        self._attempts: deque[float] = deque()

    # ------------------------------------------------------------------ issuing

    def issue(self) -> str:
        """A fresh code (replaces any earlier one). Refused while locked out."""
        with self._lock:
            if self._clock() < self._locked_until:
                raise PermissionError("pairing is locked out")
            self._code = "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))
            self._expires = self._clock() + self._ttl
            self._used = False
            return self._code

    def current(self) -> tuple[str, int] | None:
        """(code, seconds left) when a usable code exists."""
        with self._lock:
            now = self._clock()
            if self._code is None or self._used or now >= self._expires:
                return None
            return self._code, int(self._expires - now)

    def locked_for(self) -> int:
        with self._lock:
            return max(0, int(self._locked_until - self._clock()))

    # ------------------------------------------------------------------ redeeming

    def redeem(self, candidate: str) -> RedeemResult:
        with self._lock:
            now = self._clock()
            if now < self._locked_until:
                return RedeemResult(False, "locked", int(self._locked_until - now) + 1)
            while self._attempts and now - self._attempts[0] > 60:
                self._attempts.popleft()
            if len(self._attempts) >= self._max_per_minute:
                return RedeemResult(False, "rate_limited", 60)
            self._attempts.append(now)

            given = normalize(candidate)
            if self._code is None:
                return self._fail("no_code", now)
            if self._used:
                return self._fail("used", now)
            if now >= self._expires:
                return self._fail("expired", now)
            if not hmac.compare_digest(given.encode(), self._code.encode()):
                return self._fail("wrong", now)
            self._used = True  # single use: even a replay of the right code fails from here on
            self._failures = 0
            return RedeemResult(True, "ok")

    def _fail(self, reason: str, now: float) -> RedeemResult:
        self._failures += 1
        if self._failures >= self._max_failures:
            self._locked_until = now + self._lockout
            self._failures = 0
            self._code = None  # a locked-out code is dead; a new one is issued after the lockout
            return RedeemResult(False, "locked", self._lockout)
        return RedeemResult(False, reason)


# --------------------------------------------------------------------------- device tokens


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_device_token(engine: Engine, label: str = "extension") -> tuple[str, datetime]:
    token = secrets.token_urlsafe(32)
    expires = datetime.now(UTC) + timedelta(days=DEVICE_TOKEN_DAYS)
    with Session(engine) as session:
        session.execute(delete(DeviceToken).where(DeviceToken.expires_at < datetime.now(UTC)))  # type: ignore[arg-type]
        session.add(DeviceToken(token_hash=_hash(token), label=label[:40], expires_at=expires))
        session.commit()
    return token, expires


def device_token_valid(engine: Engine, candidate: str) -> bool:
    with Session(engine) as session:
        row = session.get(DeviceToken, _hash(candidate))
        if row is None:
            return False
        expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
        return expires > datetime.now(UTC)

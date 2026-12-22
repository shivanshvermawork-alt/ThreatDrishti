"""crt.sh client: Certificate Transparency search. Talks only to ``https://crt.sh/``.

The target's domain appears solely as a search term in the query string; the target itself is
never contacted. crt.sh is public and often slow or flaky (502/503, truncated or HTML bodies), so
every call has timeouts and exponential backoff, and an unparseable body counts as a failed try.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from typing import Any

import httpx

from app.clients.egress import EgressClient, EgressError, get_with_backoff

CRTSH_URL = "https://crt.sh/"
MAX_ROWS = 20_000

_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class CrtShError(Exception):
    """crt.sh could not be queried or returned nothing usable."""


def valid_search_domain(domain: str) -> str | None:
    """Lower-cased hostname, or ``None`` if it is not a plain DNS name (IPs, junk refused)."""
    cleaned = domain.strip().lower().rstrip(".") if isinstance(domain, str) else ""
    return cleaned if _HOSTNAME.match(cleaned) else None


def _check_body(response: httpx.Response) -> None:
    body = json.loads(response.text)  # ValueError (JSONDecodeError) -> counted as a failed try
    if not isinstance(body, list):
        raise ValueError("crt.sh returned JSON that is not a list")


class CrtShClient:
    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        max_retries: int = 3,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._http = EgressClient(
            headers={"Accept": "application/json", "User-Agent": "ThreatDrishtiAI-recon/0.3"},
            timeout=httpx.Timeout(connect=10.0, read=45.0, write=10.0, pool=10.0),
            transport=transport,
        )
        self._max_retries = max_retries
        self._sleep = sleep

    def close(self) -> None:
        self._http.close()

    def search(self, domain: str) -> list[dict[str, Any]]:
        """Raw crt.sh rows for ``%.domain``. Raises ``CrtShError`` on failure."""
        name = valid_search_domain(domain)
        if name is None:
            raise CrtShError("not a valid DNS name")
        try:
            response = get_with_backoff(
                self._http,
                CRTSH_URL,
                params={"q": f"%.{name}", "output": "json"},
                max_retries=self._max_retries,
                sleep=self._sleep,
                validate=_check_body,
            )
        except EgressError as exc:
            raise CrtShError(str(exc)) from exc
        rows = json.loads(response.text)
        return [row for row in rows[:MAX_ROWS] if isinstance(row, dict)]

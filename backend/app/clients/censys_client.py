"""Censys Search client (API v2 hosts endpoint). Talks only to ``https://search.censys.io/``.

Reads what Censys already indexed for an IP literal; no DNS resolution, no contact with the target.
Credentials are sent as HTTP basic auth and never logged or echoed in errors.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import httpx

from app.clients.egress import EgressClient, EgressError, get_with_backoff
from app.clients.shodan_client import public_ip

CENSYS_HOST_URL = "https://search.censys.io/api/v2/hosts/"


class CensysError(Exception):
    """Censys could not be queried or returned an unusable body."""


def _validate(response: httpx.Response) -> None:
    if not isinstance(json.loads(response.text), dict):
        raise ValueError("body is not a JSON object")


class CensysClient:
    def __init__(
        self,
        api_id: str,
        api_secret: str,
        *,
        transport: httpx.BaseTransport | None = None,
        max_retries: int = 2,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._auth = (api_id, api_secret)
        self._http = EgressClient(
            headers={"Accept": "application/json", "User-Agent": "ThreatDrishtiAI-recon/0.3"},
            timeout=httpx.Timeout(connect=10.0, read=30.0, write=10.0, pool=10.0),
            transport=transport,
        )
        self._max_retries = max_retries
        self._sleep = sleep

    def close(self) -> None:
        self._http.close()

    def host(self, ip: str) -> dict[str, Any] | None:
        address = public_ip(ip)
        if address is None:
            raise CensysError("only public IP literals can be looked up")
        if not all(self._auth):
            raise CensysError("CENSYS_API_ID / CENSYS_API_SECRET are not set")
        try:
            response = get_with_backoff(
                self._http,
                f"{CENSYS_HOST_URL}{address}",
                auth=self._auth,
                max_retries=self._max_retries,
                pass_through=(404,),
                sleep=self._sleep,
                validate=_validate,
            )
        except EgressError as exc:
            raise CensysError(str(exc)) from exc
        if response.status_code == httpx.codes.NOT_FOUND:
            return None
        body = json.loads(response.text)
        return body if isinstance(body, dict) else None

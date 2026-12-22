"""Shodan clients: the free InternetDB and (optionally) the keyed Shodan host API.

Both return what Shodan *already indexed*. Neither contacts the target. The caller passes an IP
literal; nothing here resolves DNS. Hosts are fixed (``internetdb.shodan.io`` and
``api.shodan.io``) and enforced by ``app.clients.egress``.

The Shodan API takes its key as a ``key=`` query parameter. It is never logged (egress logs only
host and path) and never put in an error message.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections.abc import Callable
from typing import Any

import httpx

from app.clients.egress import EgressClient, EgressError, get_with_backoff

INTERNETDB_URL = "https://internetdb.shodan.io/"
SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/"


class ShodanError(Exception):
    """Shodan could not be queried or returned an unusable body."""


def public_ip(value: str) -> str | None:
    """Normalised IP text if ``value`` is a globally routable IP literal, else ``None``.

    Private, loopback, link-local and reserved addresses are refused: no third-party index knows
    them, and they must not be sent to a third party at all.
    """
    try:
        address = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        return None
    return str(address) if address.is_global else None


def _validate_json_object(response: httpx.Response) -> None:
    if not isinstance(json.loads(response.text), dict):
        raise ValueError("body is not a JSON object")


class ShodanClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
        max_retries: int = 2,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._api_key = api_key or None
        self._http = EgressClient(
            headers={"Accept": "application/json", "User-Agent": "ThreatDrishtiAI-recon/0.3"},
            timeout=httpx.Timeout(connect=10.0, read=30.0, write=10.0, pool=10.0),
            transport=transport,
        )
        self._max_retries = max_retries
        self._sleep = sleep

    def close(self) -> None:
        self._http.close()

    def _fetch(self, url: str, params: dict[str, str] | None = None) -> dict[str, Any] | None:
        try:
            response = get_with_backoff(
                self._http,
                url,
                params=params,
                max_retries=self._max_retries,
                pass_through=(404,),
                sleep=self._sleep,
                validate=_validate_json_object,
            )
        except EgressError as exc:
            raise ShodanError(str(exc)) from exc
        if response.status_code == httpx.codes.NOT_FOUND:
            return None  # not indexed: a normal answer, not an error
        body = json.loads(response.text)
        return body if isinstance(body, dict) else None

    def internetdb(self, ip: str) -> dict[str, Any] | None:
        """InternetDB record for a public IP (``None`` if Shodan has nothing). Free, no key."""
        address = public_ip(ip)
        if address is None:
            raise ShodanError("only public IP literals can be looked up")
        return self._fetch(f"{INTERNETDB_URL}{address}")

    def host(self, ip: str) -> dict[str, Any] | None:
        """Full Shodan host record (needs an API key)."""
        address = public_ip(ip)
        if address is None:
            raise ShodanError("only public IP literals can be looked up")
        if not self._api_key:
            raise ShodanError("SHODAN_API_KEY is not set")
        return self._fetch(f"{SHODAN_HOST_URL}{address}", {"key": self._api_key})

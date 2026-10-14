"""CISA Known Exploited Vulnerabilities catalog. Talks only to ``https://www.cisa.gov/``.

One GET of the public JSON catalog (about a megabyte) through the egress guard. The catalog format
(``title``, ``catalogVersion``, ``dateReleased``, ``count``, ``vulnerabilities[]`` with ``cveID``,
``vendorProject``, ``product``, ``vulnerabilityName``, ``dateAdded``, ``dueDate``,
``knownRansomwareCampaignUse``, ``notes``) was checked against the live catalog; unknown extra
fields are ignored. Target hosts are never involved.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import httpx

from app.clients.egress import EgressClient, EgressError, get_with_backoff

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_BYTES = 32 * 1024 * 1024


class KevError(Exception):
    """The catalog could not be fetched or is not what it should be."""


def _check(response: httpx.Response) -> None:
    body = json.loads(response.text)
    if not isinstance(body, dict) or not isinstance(body.get("vulnerabilities"), list):
        raise ValueError("not a KEV catalog")


class KevClient:
    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        max_retries: int = 2,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._http = EgressClient(
            headers={"Accept": "application/json", "User-Agent": "ThreatDrishtiAI-risk/0.1"},
            transport=transport,
            max_bytes=MAX_BYTES,
        )
        self._max_retries = max_retries
        self._sleep = sleep

    def close(self) -> None:
        self._http.close()

    def fetch_catalog(self) -> dict[str, Any]:
        try:
            response = get_with_backoff(
                self._http,
                KEV_URL,
                max_retries=self._max_retries,
                sleep=self._sleep,
                validate=_check,
            )
        except EgressError as exc:
            raise KevError(str(exc)) from exc
        return json.loads(response.text)  # type: ignore[no-any-return]

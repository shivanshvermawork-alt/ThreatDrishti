"""FIRST EPSS scores. Talks only to ``https://api.first.org/``.

``GET /data/v1/epss?cve=A,B,C`` returns ``{"status": "OK", "data": [{"cve", "epss", "percentile",
"date"}]}`` with the scores as strings (checked against the live API). Only the CVE ids that are in
the local NVD table are asked for, in small batches. EPSS is a probability estimate, never a
verdict.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterable
from typing import Any

import httpx

from app.clients.egress import EgressClient, EgressError, get_with_backoff

EPSS_URL = "https://api.first.org/data/v1/epss"
BATCH = 50
_CVE = re.compile(r"^CVE-\d{4}-\d{4,19}$")


class EpssError(Exception):
    """EPSS could not be fetched or returned something unusable."""


def _check(response: httpx.Response) -> None:
    body = json.loads(response.text)
    if not isinstance(body, dict) or not isinstance(body.get("data"), list):
        raise ValueError("not an EPSS response")


class EpssClient:
    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        max_retries: int = 2,
        sleep: Callable[[float], None] = time.sleep,
        pause: float = 0.3,
    ) -> None:
        self._http = EgressClient(
            headers={"Accept": "application/json", "User-Agent": "ThreatDrishtiAI-risk/0.1"},
            transport=transport,
        )
        self._max_retries = max_retries
        self._sleep = sleep
        self._pause = pause

    def close(self) -> None:
        self._http.close()

    def fetch(self, cve_ids: Iterable[str]) -> list[dict[str, Any]]:
        """Raw EPSS rows for the valid ids, batch by batch. Raises ``EpssError`` on failure."""
        ids = sorted({c.upper() for c in cve_ids if isinstance(c, str) and _CVE.match(c.upper())})
        rows: list[dict[str, Any]] = []
        for start in range(0, len(ids), BATCH):
            batch = ids[start : start + BATCH]
            try:
                response = get_with_backoff(
                    self._http,
                    EPSS_URL,
                    params={"cve": ",".join(batch)},
                    max_retries=self._max_retries,
                    sleep=self._sleep,
                    validate=_check,
                )
            except EgressError as exc:
                raise EpssError(str(exc)) from exc
            rows.extend(r for r in json.loads(response.text)["data"] if isinstance(r, dict))
            if start + BATCH < len(ids):
                self._sleep(self._pause)
        return rows

"""NVD CVE API 2.0 client - the ONLY outbound caller for NVD (docs/SPEC.md sections 2 and 8).

Used by the offline sync job (``python -m app.nvd sync``), never by the agent tools: the
``nvd_cve_search`` tool reads the local database only.

Facts from the NVD developer docs (checked 2026-10-14):
  * endpoint  ``https://services.nvd.nist.gov/rest/json/cves/2.0``
  * product filter  ``virtualMatchString=cpe:2.3:a:<vendor>:<product>`` (version part optional)
  * pagination  ``startIndex`` / ``resultsPerPage`` (default and maximum 2000), offset based
  * API key  request header ``apiKey`` (value is case sensitive)
  * rate limit  5 requests / rolling 30 s without a key, 50 with one; NVD recommends sleeping
    about 6 s between requests. We stay below that: 6.5 s without a key, 1.0 s with one.

The host is fixed and enforced by ``app.clients.egress`` (allowlist, https only, no redirects), so a
response cannot move the key elsewhere. The key is only ever placed in the request header: it is
never logged and never put in an error message.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterator
from types import TracebackType
from typing import Any

import httpx

from app.clients.egress import EgressClient, EgressTransportError
from app.grounding.cpe_matcher import escape_cpe_component

logger = logging.getLogger("threatdrishti.nvd")

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_HOST = "services.nvd.nist.gov"

DEFAULT_PAGE_SIZE = 2000  # NVD's default and maximum
MAX_PAGES_PER_PRODUCT = 200  # hard stop against a misbehaving server (= 400k CVEs per product)

INTERVAL_WITH_KEY_S = 1.0
INTERVAL_WITHOUT_KEY_S = 6.5

# 403 is included on purpose: NVD's firewall answers 403 when the rate limit is exceeded.
RETRY_STATUSES = frozenset({403, 429, 500, 502, 503, 504})
BACKOFF_BASE_S = 2.0
BACKOFF_MAX_S = 60.0
MAX_RETRIES = 5

_TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=10.0)


class NvdClientError(Exception):
    """A request to NVD failed for good (after retries) or returned something unusable."""


def match_string_for(vendor: str, product: str) -> str:
    """``cpe:2.3:a:vendor:product`` for the ``virtualMatchString`` parameter."""
    return f"cpe:2.3:a:{escape_cpe_component(vendor)}:{escape_cpe_component(product)}"


class NvdClient:
    """Synchronous, rate-limited, retrying client for the NVD CVE API 2.0."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
        min_interval_s: float | None = None,
        max_retries: int = MAX_RETRIES,
        page_size: int = DEFAULT_PAGE_SIZE,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._has_key = bool(api_key)
        headers = {"Accept": "application/json", "User-Agent": "ThreatDrishtiAI-nvd-sync/0.2"}
        if api_key:
            headers["apiKey"] = api_key
        self._http = EgressClient(headers=headers, timeout=_TIMEOUT, transport=transport)
        self._min_interval = (
            min_interval_s
            if min_interval_s is not None
            else (INTERVAL_WITH_KEY_S if self._has_key else INTERVAL_WITHOUT_KEY_S)
        )
        self._max_retries = max_retries
        self._page_size = max(1, min(page_size, DEFAULT_PAGE_SIZE))
        self._sleep = sleep
        self._clock = clock
        self._last_request_at: float | None = None

    # ------------------------------------------------------------------ lifecycle

    @property
    def has_api_key(self) -> bool:
        return self._has_key

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> NvdClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # ------------------------------------------------------------------ requests

    def _throttle(self) -> None:
        if self._last_request_at is not None:
            wait = self._min_interval - (self._clock() - self._last_request_at)
            if wait > 0:
                self._sleep(wait)
        self._last_request_at = self._clock()

    @staticmethod
    def _retry_after_s(response: httpx.Response) -> float | None:
        value = response.headers.get("Retry-After", "").strip()
        if value.isdigit():
            return min(float(value), BACKOFF_MAX_S)
        return None

    def _get_json(self, params: dict[str, str | int]) -> dict[str, Any]:
        last_problem = "no attempt made"
        for attempt in range(self._max_retries + 1):
            self._throttle()
            try:
                response = self._http.get(NVD_API_URL, params=params)
            except EgressTransportError as exc:  # timeouts, connection resets, DNS...
                last_problem = str(exc)
                delay = min(BACKOFF_BASE_S * 2**attempt, BACKOFF_MAX_S)
            else:
                if response.status_code == httpx.codes.OK:
                    return self._parse(response)
                if response.status_code not in RETRY_STATUSES:
                    message = response.headers.get("message", "")[:200]
                    raise NvdClientError(
                        f"NVD returned HTTP {response.status_code}"
                        + (f" ({message})" if message else "")
                    )
                last_problem = f"HTTP {response.status_code}"
                retry_after = self._retry_after_s(response)
                delay = (
                    retry_after
                    if retry_after is not None
                    else min(BACKOFF_BASE_S * 2**attempt, BACKOFF_MAX_S)
                )
            if attempt < self._max_retries:
                logger.warning(
                    "NVD request failed (%s); retry %d/%d in %.1fs",
                    last_problem,
                    attempt + 1,
                    self._max_retries,
                    delay,
                )
                self._sleep(delay)
        raise NvdClientError(
            f"NVD request failed after {self._max_retries} retries: {last_problem}"
        )

    @staticmethod
    def _parse(response: httpx.Response) -> dict[str, Any]:
        try:
            body = response.json()
        except ValueError as exc:
            raise NvdClientError("NVD returned a response that is not JSON") from exc
        if (
            not isinstance(body, dict)
            or not isinstance(body.get("vulnerabilities"), list)
            or not isinstance(body.get("totalResults"), int)
        ):
            raise NvdClientError("NVD response has an unexpected shape")
        return body

    # ------------------------------------------------------------------ public API

    def fetch_product_pages(self, vendor: str, product: str) -> Iterator[dict[str, Any]]:
        """Yield every raw response page of CVEs whose configurations mention vendor:product.

        Paginates with ``startIndex`` until ``totalResults`` is covered. Raises
        ``NvdClientError`` if a page comes back empty before the total is reached.
        """
        match_string = match_string_for(vendor, product)
        start = 0
        for _ in range(MAX_PAGES_PER_PRODUCT):
            page = self._get_json(
                {
                    "virtualMatchString": match_string,
                    "startIndex": start,
                    "resultsPerPage": self._page_size,
                }
            )
            yield page
            received = len(page["vulnerabilities"])
            start += received
            if start >= page["totalResults"]:
                return
            if received == 0:
                raise NvdClientError(
                    f"NVD returned an empty page at index {start} of {page['totalResults']}"
                )
        raise NvdClientError(f"gave up after {MAX_PAGES_PER_PRODUCT} pages for {vendor}:{product}")

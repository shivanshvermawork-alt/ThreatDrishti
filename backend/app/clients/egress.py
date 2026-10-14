"""The single outbound HTTP wrapper. Every request the backend makes goes through here.

Policy (docs/SPEC.md sections 2 and 8):

* **Host allowlist.** Only the fixed API hosts below. Anything else - an IP literal, a host that
  came out of telemetry, a redirect target - raises ``EgressBlockedError`` *before* a socket is
  opened. The check runs in the transport, so it also covers redirects and any code path that
  reaches the underlying ``httpx`` client.
* HTTPS only, default port only, no credentials in the URL, redirects never followed.
* Timeouts on every call and a cap on the response size.
* Query strings are never logged (the Shodan API takes its key there).

Nothing in the backend may import an HTTP library outside ``backend/app/clients/``; the safety
tests enforce it, and no client may be pointed at a target host.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

import httpx

logger = logging.getLogger("threatdrishti.egress")

# The complete list of hosts the backend may ever contact. Changing it means changing SPEC.md.
ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "services.nvd.nist.gov",
        "crt.sh",
        "internetdb.shodan.io",
        "api.shodan.io",
        "search.censys.io",
        "www.cisa.gov",  # CISA KEV catalog (Item 2)
        "api.first.org",  # FIRST EPSS scores (Item 2)
    }
)

DEFAULT_TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=10.0)
DEFAULT_MAX_BYTES = 64 * 1024 * 1024


class EgressError(Exception):
    """Base class for outbound-request failures."""


class EgressBlockedError(EgressError):
    """The request violated the egress policy and was never sent."""


class EgressTransportError(EgressError):
    """Network-level failure (timeout, connection reset...). Safe to retry."""


class EgressTooLargeError(EgressError):
    """The response exceeded the size cap."""


def check_url(url: str | httpx.URL) -> httpx.URL:
    """Raise ``EgressBlockedError`` unless ``url`` is an https URL to an allowlisted host."""
    try:
        parsed = httpx.URL(str(url))
    except (httpx.InvalidURL, ValueError) as exc:
        raise EgressBlockedError("malformed URL") from exc
    host = (parsed.host or "").lower().rstrip(".")
    if parsed.scheme != "https":
        raise EgressBlockedError(f"scheme {parsed.scheme!r} is not allowed (https only)")
    if host not in ALLOWED_HOSTS:
        raise EgressBlockedError(f"host {host!r} is not on the egress allowlist")
    if parsed.port not in (None, 443):
        raise EgressBlockedError("non-default ports are not allowed")
    if parsed.userinfo:
        raise EgressBlockedError("credentials in the URL are not allowed")
    return parsed


class _GuardedTransport(httpx.BaseTransport):
    """Wraps the real (or mock) transport and applies ``check_url`` to every request."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        check_url(request.url)
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()


class EgressClient:
    """Synchronous GET-only client bound to the allowlist."""

    def __init__(
        self,
        *,
        headers: Mapping[str, str] | None = None,
        timeout: httpx.Timeout | None = None,
        transport: httpx.BaseTransport | None = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self._max_bytes = max_bytes
        self.timeout = timeout or DEFAULT_TIMEOUT
        self.follow_redirects = False
        self._http = httpx.Client(
            headers=dict(headers or {}),
            timeout=self.timeout,
            follow_redirects=False,
            transport=_GuardedTransport(transport or httpx.HTTPTransport()),
        )

    def get(
        self,
        url: str,
        *,
        params: Mapping[str, str | int] | None = None,
        headers: Mapping[str, str] | None = None,
        auth: tuple[str, str] | None = None,
    ) -> httpx.Response:
        target = check_url(url)  # fail before building anything else
        logger.debug("GET https://%s%s", target.host, target.path)  # never the query string
        try:
            with self._http.stream(
                "GET",
                url,
                params=dict(params) if params else None,
                headers=dict(headers) if headers else None,
                auth=httpx.BasicAuth(*auth) if auth else None,
            ) as response:
                declared = response.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > self._max_bytes:
                    raise EgressTooLargeError("response is larger than the size cap")
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > self._max_bytes:
                        raise EgressTooLargeError("response is larger than the size cap")
                # iter_bytes() already decoded the body: do not apply the encoding headers a second time
                headers = httpx.Headers(response.headers)
                for stale in ("content-encoding", "content-length", "transfer-encoding"):
                    headers.pop(stale, None)
                return httpx.Response(
                    response.status_code,
                    headers=headers,
                    content=bytes(body),
                    request=response.request,
                )
        except httpx.TransportError as exc:
            raise EgressTransportError(f"network error ({type(exc).__name__})") from exc

    def close(self) -> None:
        self._http.close()


def get_with_backoff(
    client: EgressClient,
    url: str,
    *,
    params: Mapping[str, str | int] | None = None,
    headers: Mapping[str, str] | None = None,
    auth: tuple[str, str] | None = None,
    max_retries: int = 3,
    retry_statuses: Iterable[int] = (429, 500, 502, 503, 504),
    pass_through: Iterable[int] = (),
    base_delay_s: float = 2.0,
    max_delay_s: float = 30.0,
    sleep: Callable[[float], None] = time.sleep,
    validate: Callable[[httpx.Response], Any] | None = None,
) -> httpx.Response:
    """GET with exponential backoff.

    Retries network errors, ``retry_statuses`` and (when ``validate`` raises ``ValueError``) bodies
    that do not parse. Statuses in ``pass_through`` (for example 404) are returned as they are.
    Raises ``EgressError`` once the retries are used up.
    """
    retryable = frozenset(retry_statuses)
    passthrough = frozenset(pass_through)
    last = "no attempt made"
    for attempt in range(max_retries + 1):
        try:
            response = client.get(url, params=params, headers=headers, auth=auth)
        except EgressTransportError as exc:
            last = str(exc)
        else:
            if response.status_code in passthrough:
                return response
            if response.status_code == httpx.codes.OK:
                try:
                    if validate is not None:
                        validate(response)
                except ValueError:
                    last = "response body could not be parsed"
                else:
                    return response
            elif response.status_code in retryable:
                last = f"HTTP {response.status_code}"
            else:
                raise EgressError(f"remote returned HTTP {response.status_code}")
        if attempt < max_retries:
            delay = min(base_delay_s * 2**attempt, max_delay_s)
            logger.warning("request failed (%s); retry %d/%d", last, attempt + 1, max_retries)
            sleep(delay)
    raise EgressError(f"gave up after {max_retries} retries: {last}")

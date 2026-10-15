"""The evaluation collector: one GET of a listed site's front page, like a browser, and nothing else.

This is evaluation tooling, NOT part of the backend (``backend/app`` never imports it; a test
enforces that). It is deliberately narrow:

* it only contacts hosts that are listed in the sites file (whose ``owner_permission`` was already
  checked); every request goes through ``Collector._get``, which refuses any other host, scheme or port;
* it honours ``robots.txt``: the file is fetched once and, if it forbids this user agent from the
  page, the page is not requested at all (robots.txt unreachable or answering 5xx/429 counts as
  "disallowed", as RFC 9309 says);
* it never makes more than TWO requests to a site: one ``GET /robots.txt`` and one ``GET`` of the
  page. (The task asked for at most one request per site and robots.txt compliance; the robots.txt
  fetch is the minimum for compliance, so the page itself is requested at most once.)
* it identifies itself in the User-Agent, follows no redirects (a redirect to another host would be an
  unlisted host), keeps no cookies, sends no body or query string and caps the response body at 1 MiB.

What it returns is built exactly like the extension builds it (``benchmark.telemetry_sim.build_telemetry``:
allow-listed headers, cookie names only, URLs without query tokens, DOM markers).
"""

from __future__ import annotations

import http.client
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib import robotparser
from urllib.parse import urlsplit

from benchmark import telemetry_sim

from .config import Site

PRODUCT_TOKEN = "ThreatDrishtiAI-evaluation"  # noqa: S105 - the robots.txt agent name, not a secret
MAX_REQUESTS_PER_SITE = 2  # robots.txt + the page
MAX_BODY_BYTES = 1_000_000
TIMEOUT_S = 10.0


class CollectorError(Exception):
    """The site could not be collected (reason in the message); nothing partial is kept."""


class HostRefused(CollectorError):
    """A request was asked for a host, scheme or port that the sites file does not list."""


class RobotsDisallowed(CollectorError):
    """robots.txt forbids (or could not be read safely), so the page was not requested."""


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    peer_ip: str | None = None


Transport = Callable[[str, str, float], Response]  # (url, user_agent, timeout) -> response


def user_agent(contact: str) -> str:
    return (
        f"{PRODUCT_TOKEN}/1 (passive single GET for a ThreatDrishtiAI evaluation of sites whose "
        f"owner permitted it; contact: {contact})"
    )


def http_transport(url: str, agent: str, timeout: float) -> Response:
    """One GET, no redirects, no cookies, body capped. The only network code of the harness."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme == "https":
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, parts.port or 443, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        connection = http.client.HTTPConnection(host, parts.port or 80, timeout=timeout)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        connection.request(
            "GET",
            path,
            headers={
                "User-Agent": agent,
                "Accept": "text/html,text/plain;q=0.9",
                "Connection": "close",
            },
        )
        peer = connection.sock.getpeername()[0] if connection.sock else None
        response = connection.getresponse()
        body = response.read(MAX_BODY_BYTES + 1)[:MAX_BODY_BYTES]
        return Response(response.status, list(response.getheaders()), body, peer)
    except (OSError, http.client.HTTPException) as exc:
        raise CollectorError(f"could not read {url}: {exc}") from exc
    finally:
        connection.close()


@dataclass(slots=True)
class Collected:
    site: str
    telemetry: dict[str, Any]
    notes: list[str] = field(default_factory=list)
    requests: int = 0


class Collector:
    def __init__(
        self,
        sites: tuple[Site, ...],
        contact: str,
        *,
        transport: Transport = http_transport,
        timeout: float = TIMEOUT_S,
        pause: float = 1.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._sites = {s.name: s for s in sites}
        self._allowed = {
            (s.scheme, s.host, s.port or (443 if s.scheme == "https" else 80)) for s in sites
        }
        self._agent = user_agent(contact)
        self._transport = transport
        self._timeout = timeout
        self._pause = pause
        self._sleep = sleep
        self._count: dict[str, int] = {}
        self._first = True

    @property
    def agent(self) -> str:
        return self._agent

    def requests_to(self, site: Site) -> int:
        return self._count.get(site.name, 0)

    def _get(self, site: Site, url: str) -> Response:
        """The single door for requests: listed host only, at most MAX_REQUESTS_PER_SITE per site."""
        parts = urlsplit(url)
        key = (
            parts.scheme,
            (parts.hostname or "").lower(),
            parts.port or (443 if parts.scheme == "https" else 80),
        )
        if site.name not in self._sites or key not in self._allowed:
            raise HostRefused(f"{url} is not a listed site; refusing to contact it")
        if key != (site.scheme, site.host, site.port or (443 if site.scheme == "https" else 80)):
            raise HostRefused(f"{url} is not the host of site {site.name}; refusing")
        if self._count.get(site.name, 0) >= MAX_REQUESTS_PER_SITE:
            raise CollectorError(
                f"site {site.name}: the request limit of {MAX_REQUESTS_PER_SITE} was reached"
            )
        self._count[site.name] = self._count.get(site.name, 0) + 1
        return self._transport(url, self._agent, self._timeout)

    def _robots_allows(self, site: Site) -> tuple[bool, str]:
        try:
            reply = self._get(site, f"{site.origin()}/robots.txt")
        except HostRefused:
            raise
        except CollectorError as exc:
            return False, f"robots.txt could not be read ({exc}); treated as disallowed"
        if reply.status == 429 or reply.status >= 500:
            return False, f"robots.txt answered {reply.status}; treated as disallowed (RFC 9309)"
        if reply.status >= 400 or reply.status in (204, 205):
            return True, f"robots.txt answered {reply.status}: no restrictions"
        if 300 <= reply.status < 400:
            return (
                True,
                f"robots.txt answered {reply.status} (not followed): no restrictions assumed",
            )
        parser = robotparser.RobotFileParser()
        parser.parse(reply.body.decode("utf-8", "replace").splitlines())
        if parser.can_fetch(PRODUCT_TOKEN, site.url):
            return True, "robots.txt allows this page"
        return False, "robots.txt disallows this user agent for the page"

    def collect(self, site: Site) -> Collected:
        """robots.txt, then (if allowed) one GET of the site's page, as extension-style telemetry."""
        if not self._first and self._pause > 0:
            self._sleep(self._pause)  # a short pause between sites
        self._first = False
        allowed, why = self._robots_allows(site)
        if not allowed:
            raise RobotsDisallowed(f"{site.name}: {why}; the page was not requested")
        notes = [why]
        reply = self._get(site, site.url)
        if 300 <= reply.status < 400:
            target = next((v for k, v in reply.headers if k.lower() == "location"), "?")
            notes.append(
                f"the page answered {reply.status} (redirect to {target[:200]}); not followed"
            )
        fetched = telemetry_sim.Fetched(
            site.url,
            reply.status,
            reply.headers,
            reply.body.decode("utf-8", "replace"),
            reply.peer_ip,
        )
        telemetry = telemetry_sim.build_telemetry(fetched, now=datetime.now(UTC))
        return Collected(site.name, telemetry, notes, self.requests_to(site))

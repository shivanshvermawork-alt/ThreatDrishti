"""Stand-in for "the user opens the page in Chrome": one GET of ``/`` on a LOOPBACK benchmark target.

Docker mode only. In normal use the extension captures this telemetry from the user's own browser;
here a tiny script does the one thing the browser would, so the benchmark can run unattended on the
containers in ``evaluation/docker``. It is NOT part of the backend (``backend/app`` never imports
it, a test enforces that) and it is deliberately narrow:

* the host must be ``127.0.0.1``, ``localhost`` or ``::1`` - anything else raises before a socket opens;
* exactly one request, ``GET`` of the path in the URL, no redirects followed, no cookies kept, body
  capped at 1 MiB, short timeout; scripts and other sub-resources are never fetched (only listed);
* what it returns is built the way the extension builds it: allow-listed headers, cookie names only,
  URLs without query tokens, DOM markers in the notation the fingerprint rules use.

It sends no payload, probes no paths and cannot be pointed at a remote host.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
HEADER_ALLOWLIST_FILE = REPO_ROOT / "extension" / "src" / "shared" / "header-allowlist.json"

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
USER_AGENT = "ThreatDrishtiAI-benchmark-browser-sim/1"
MAX_BODY_BYTES = 1_000_000
VERSION_PARAMS = frozenset({"ver", "v", "version"})
_VERSION_VALUE = re.compile(r"^\d+(?:\.\d+){0,3}(?:[-.][A-Za-z0-9]{1,10})?$")
_COOKIE_NAME = re.compile(r"^[A-Za-z0-9_.\-%]{1,64}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class SimError(Exception):
    """The visit was refused or failed."""


@dataclass(slots=True)
class Fetched:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: str
    remote_ip: str | None


def header_allowlist() -> frozenset[str]:
    data = json.loads(HEADER_ALLOWLIST_FILE.read_text(encoding="utf-8"))
    return frozenset(name.lower() for name in data["headers"])


def require_loopback(url: str) -> tuple[str, int, str]:
    """(host, port, path) of a loopback http URL; anything else is refused."""
    parts = urlsplit(url)
    if parts.scheme != "http":
        raise SimError(f"only http URLs on loopback are allowed, not {parts.scheme!r}")
    host = (parts.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise SimError(f"refusing {host!r}: the benchmark browser stand-in only talks to loopback")
    if parts.username or parts.password:
        raise SimError("credentials in the URL are not allowed")
    path = parts.path or "/"
    return host, parts.port or 80, path


def fetch(url: str, *, timeout: float = 5.0) -> Fetched:
    host, port, path = require_loopback(url)
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request(
            "GET",
            path,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html", "Connection": "close"},
        )
        # the socket is closed once a "Connection: close" response has been read: ask for the peer now
        peer = connection.sock.getpeername()[0] if connection.sock else None
        response = connection.getresponse()  # redirects are not followed: http.client never does
        raw = response.read(MAX_BODY_BYTES + 1)[:MAX_BODY_BYTES]
        headers = [(name, value) for name, value in response.getheaders()]
        return Fetched(url, response.status, headers, raw.decode("utf-8", "replace"), peer)
    except (OSError, http.client.HTTPException) as exc:
        raise SimError(f"could not read {url}: {exc}") from exc
    finally:
        connection.close()


def wait_until_ready(url: str, seconds: float = 60.0, interval: float = 1.0) -> Fetched:
    """Poll until the target answers (any HTTP status counts: Tomcat's root is a 404 page)."""
    deadline = time.monotonic() + seconds
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return fetch(url)
        except SimError as exc:
            last = exc
            time.sleep(interval)
    raise SimError(f"{url} did not answer within {seconds:.0f}s: {last}")


# --------------------------------------------------------------------------- HTML facts


class _Page(HTMLParser):
    """Collects the facts the extension's page reader collects, from static HTML only."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.generators: list[str] = []
        self.scripts: list[str] = []
        self.ng_version: str | None = None
        self.headings: list[str] = []
        self.footers: list[str] = []
        self._capture: str | None = None
        self._buffer: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k.lower(): (v or "") for k, v in attrs}
        if (
            tag == "meta"
            and values.get("name", "").lower() == "generator"
            and values.get("content")
        ):
            self.generators.append(values["content"])
        elif tag == "script" and values.get("src"):
            self.scripts.append(values["src"])
        if "ng-version" in values and self.ng_version is None:
            self.ng_version = values["ng-version"]
        if tag in ("title", "h1", "h3", "footer"):
            self._capture, self._buffer = tag, []

    def handle_data(self, data: str) -> None:
        if self._capture is not None:
            self._buffer.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag != self._capture:
            return
        text = re.sub(r"\s+", " ", "".join(self._buffer)).strip()[:160]
        if text:
            if tag == "title" and not self.title:
                self.title = text
            elif tag in ("h1", "h3") and len(self.headings) < 4:
                self.headings.append(text)
            elif tag == "footer" and len(self.footers) < 3:
                self.footers.append(text)
        self._capture = None


# --------------------------------------------------------------------------- redaction


def redact_url(raw: str, *, keep_version_params: bool) -> str | None:
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    netloc = parts.hostname + (f":{parts.port}" if parts.port else "")
    query = ""
    if keep_version_params:
        kept = [
            (k, v)
            for k, v in parse_qsl(parts.query)
            if k.lower() in VERSION_PARAMS and _VERSION_VALUE.match(v)
        ]
        query = urlencode(kept)
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))[:500]


def _clean(value: str, limit: int) -> str:
    return _CONTROL.sub("", value)[:limit]


def build_telemetry(fetched: Fetched, *, now: datetime | None = None) -> dict[str, object]:
    """The ``telemetry`` payload for one visit, in the extension's format (SPEC section 11.3)."""
    allowed = header_allowlist()
    headers: dict[str, str] = {}
    cookie_names: list[str] = []
    for name, value in fetched.headers:
        lowered = name.lower()
        if lowered == "set-cookie":
            cookie = value.split(";", 1)[0].split("=", 1)[0].strip()
            if _COOKIE_NAME.match(cookie) and cookie not in cookie_names and len(cookie_names) < 30:
                cookie_names.append(cookie)
        elif lowered in allowed and value.strip() and lowered not in headers and len(headers) < 40:
            headers[lowered] = _clean(re.sub(r"\?[^\s<>\"';,]*", "", value), 300).strip()

    page = _Page()
    with contextlib.suppress(Exception):  # hostile markup can break HTMLParser; keep what was read
        page.feed(fetched.body)
        page.close()

    scripts: list[str] = []
    for src in page.scripts:
        absolute = redact_url(urljoin(fetched.url, src), keep_version_params=True)
        if absolute and absolute not in scripts and len(scripts) < 100:
            scripts.append(absolute)

    markers: list[str] = []

    def add(prefix: str, value: str | None) -> None:
        if value:
            marker = f"{prefix}={_clean(value, 200)}"
            if marker not in markers and len(markers) < 60:
                markers.append(marker)

    add("title", page.title)
    for generator in page.generators:
        add("meta[generator]", generator)
    add("attr:ng-version", page.ng_version)
    for footer in page.footers:
        add("footer", footer)
    for heading in page.headings:
        add("h3", heading)

    payload: dict[str, object] = {
        "url": redact_url(fetched.url, keep_version_params=False) or fetched.url,
        "status_code": fetched.status,
        "headers": headers,
        "script_urls": scripts,
        "dom_markers": markers,
        "cookie_names": cookie_names,
        "captured_at": (now or datetime.now(UTC)).isoformat(),
    }
    if fetched.remote_ip:
        payload["remote_ip"] = fetched.remote_ip
    return payload


def simulate_visit(url: str) -> dict[str, object]:
    """One loopback GET, turned into extension-style telemetry."""
    return build_telemetry(fetch(url))

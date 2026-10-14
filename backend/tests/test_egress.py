"""The egress guard: one HTTP wrapper, a fixed host allowlist, no redirects, no sockets in tests."""

from __future__ import annotations

import logging
import socket

import httpx
import pytest

from app.clients.egress import (
    ALLOWED_HOSTS,
    EgressBlockedError,
    EgressClient,
    EgressError,
    EgressTooLargeError,
    check_url,
    get_with_backoff,
)
from tests.conftest import NetworkBlockedError


def ok_transport(calls: list[httpx.Request] | None = None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request)
        return httpx.Response(200, json={"ok": True})

    return httpx.MockTransport(handler)


def test_allowlist_is_exactly_the_documented_hosts() -> None:
    assert {
        "services.nvd.nist.gov",
        "crt.sh",
        "internetdb.shodan.io",
        "api.shodan.io",
        "search.censys.io",
        "www.cisa.gov",
        "api.first.org",
    } == ALLOWED_HOSTS


@pytest.mark.parametrize("host", sorted(ALLOWED_HOSTS))
def test_allowlisted_hosts_pass(host: str) -> None:
    assert check_url(f"https://{host}/anything?q=1").host == host


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/",
        "https://t1.staging.example.test/",  # a host straight out of telemetry
        "https://10.20.0.11/",  # an IP literal
        "https://127.0.0.1/",
        "https://crt.sh.evil.example/",  # allowed name as a prefix of another host
        "https://evilcrt.sh/",
        "https://sub.crt.sh/",  # subdomains are not implicitly allowed
        "https://crt.sh@evil.example/",  # userinfo trick
        "https://user:pw@crt.sh/",
        "http://crt.sh/",  # plain http
        "ftp://crt.sh/",
        "https://crt.sh:8443/",  # non-default port
        "file:///etc/passwd",
        "//crt.sh/",
        "not a url",
        "",
    ],
)
def test_everything_else_is_blocked(url: str) -> None:
    with pytest.raises(EgressBlockedError):
        check_url(url)


def test_blocked_request_never_reaches_the_transport() -> None:
    calls: list[httpx.Request] = []
    client = EgressClient(transport=ok_transport(calls))
    with pytest.raises(EgressBlockedError):
        client.get("https://t1.staging.example.test/")
    assert calls == []


def test_the_transport_enforces_the_guard_even_if_the_wrapper_is_bypassed() -> None:
    calls: list[httpx.Request] = []
    client = EgressClient(transport=ok_transport(calls))
    with pytest.raises(EgressBlockedError):
        client._http.get("https://evil.example/")  # straight at the underlying httpx client
    assert calls == []


def test_redirects_are_not_followed_so_a_response_cannot_pivot_the_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

    client = EgressClient(transport=httpx.MockTransport(handler))
    response = client.get("https://crt.sh/")
    assert response.status_code == 302  # returned as-is, never followed


def test_allowed_request_works_and_returns_the_body() -> None:
    calls: list[httpx.Request] = []
    client = EgressClient(transport=ok_transport(calls))
    response = client.get("https://crt.sh/", params={"q": "%.example.test"})
    assert response.json() == {"ok": True}
    assert calls[0].url.params["q"] == "%.example.test"


def test_response_size_cap() -> None:
    client = EgressClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 5000)),
        max_bytes=1000,
    )
    with pytest.raises(EgressTooLargeError):
        client.get("https://crt.sh/")


def test_query_string_is_never_logged(caplog: pytest.LogCaptureFixture) -> None:
    client = EgressClient(transport=ok_transport())
    with caplog.at_level(logging.DEBUG, logger="threatdrishti.egress"):
        client.get("https://api.shodan.io/shodan/host/8.8.8.8", params={"key": "SECRET-KEY-123"})
    assert "SECRET-KEY-123" not in caplog.text
    assert "api.shodan.io" in caplog.text


class TestBackoff:
    def test_retries_then_succeeds(self) -> None:
        responses = iter([502, 503, 200])
        sleeps: list[float] = []
        client = EgressClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(next(responses), json={}))
        )
        response = get_with_backoff(client, "https://crt.sh/", sleep=sleeps.append)
        assert response.status_code == 200
        assert sleeps == [2.0, 4.0]

    def test_gives_up(self) -> None:
        client = EgressClient(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
        with pytest.raises(EgressError, match="gave up"):
            get_with_backoff(client, "https://crt.sh/", max_retries=2, sleep=lambda _s: None)

    def test_pass_through_status_is_returned(self) -> None:
        client = EgressClient(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
        response = get_with_backoff(client, "https://crt.sh/", pass_through=(404,))
        assert response.status_code == 404

    def test_unexpected_status_is_not_retried(self) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(401)

        client = EgressClient(transport=httpx.MockTransport(handler))
        with pytest.raises(EgressError, match="401"):
            get_with_backoff(client, "https://crt.sh/", sleep=lambda _s: None)
        assert calls["n"] == 1

    def test_unparseable_body_counts_as_a_failed_try(self) -> None:
        bodies = iter([b"<html>", b"[]"])
        client = EgressClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(200, content=next(bodies)))
        )

        def validate(response: httpx.Response) -> None:
            response.json()

        response = get_with_backoff(
            client, "https://crt.sh/", sleep=lambda _s: None, validate=validate
        )
        assert response.json() == []


class TestSocketsAreBlockedInTests:
    def test_real_connections_fail_loudly(self) -> None:
        with pytest.raises(NetworkBlockedError):
            socket.create_connection(("93.184.216.34", 80), timeout=1)

    def test_dns_lookups_fail_loudly(self) -> None:
        with pytest.raises(NetworkBlockedError):
            socket.getaddrinfo("crt.sh", 443)

    def test_an_unmocked_client_cannot_reach_an_allowed_host_either(self) -> None:
        client = EgressClient()  # real transport
        with pytest.raises(NetworkBlockedError):
            client.get("https://crt.sh/")

    def test_loopback_stays_usable_for_the_test_machinery(self) -> None:
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        client = socket.create_connection(server.getsockname(), timeout=2)
        client.close()
        server.close()


def test_gzip_encoded_bodies_are_decoded_exactly_once() -> None:
    """Regression: the rebuilt response used to keep Content-Encoding and decode the body twice."""
    import gzip

    payload = gzip.compress(b'{"ok": true}')

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=payload,
            headers={"content-encoding": "gzip", "content-type": "application/json"},
        )

    client = EgressClient(transport=httpx.MockTransport(handler))
    response = client.get("https://www.cisa.gov/x.json")
    assert response.json() == {"ok": True}
    assert "content-encoding" not in response.headers

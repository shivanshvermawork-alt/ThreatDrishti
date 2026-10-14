"""NvdClient behaviour against a mock transport. No test here touches the network."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.clients.nvd_client import (
    NVD_API_URL,
    NvdClient,
    NvdClientError,
    match_string_for,
)
from tests.nvd_fixtures import page, vulnerability

SECRET = "sentinel-key-0123456789"


class FakeTime:
    """A clock that only moves when the client sleeps."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def make_client(
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    api_key: str | None = None,
    time: FakeTime | None = None,
    **kwargs: Any,
) -> tuple[NvdClient, FakeTime]:
    time = time or FakeTime()
    client = NvdClient(
        api_key,
        transport=httpx.MockTransport(handler),
        sleep=time.sleep,
        clock=time.clock,
        **kwargs,
    )
    return client, time


def one_page_handler(requests: list[httpx.Request]) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=page([vulnerability("CVE-2099-0001")]))

    return handler


class TestRequestShape:
    def test_calls_the_fixed_nvd_endpoint_with_virtual_match_string(self) -> None:
        requests: list[httpx.Request] = []
        client, _ = make_client(one_page_handler(requests))
        list(client.fetch_product_pages("apache", "http_server"))
        (request,) = requests
        assert str(request.url).startswith(NVD_API_URL + "?")
        assert request.url.host == "services.nvd.nist.gov"
        assert request.url.scheme == "https"
        assert request.url.params["virtualMatchString"] == "cpe:2.3:a:apache:http_server"
        assert request.url.params["startIndex"] == "0"
        assert request.url.params["resultsPerPage"] == "2000"

    def test_api_key_goes_in_the_apikey_header_only(self) -> None:
        requests: list[httpx.Request] = []
        client, _ = make_client(one_page_handler(requests), api_key=SECRET)
        list(client.fetch_product_pages("apache", "log4j"))
        (request,) = requests
        assert request.headers["apiKey"] == SECRET
        assert SECRET not in str(request.url)

    def test_no_key_means_no_header(self) -> None:
        requests: list[httpx.Request] = []
        client, _ = make_client(one_page_handler(requests))
        list(client.fetch_product_pages("apache", "log4j"))
        assert "apikey" not in requests[0].headers

    def test_special_characters_are_escaped_in_the_match_string(self) -> None:
        assert match_string_for("acme", "c++") == r"cpe:2.3:a:acme:c\+\+"

    def test_default_intervals_follow_the_documented_rate_limits(self) -> None:
        with_key, _ = make_client(one_page_handler([]), api_key=SECRET)
        without_key, _ = make_client(one_page_handler([]))
        assert with_key._min_interval == 1.0  # 50 requests / 30 s allowed
        assert without_key._min_interval >= 6.0  # 5 requests / 30 s allowed

    def test_client_has_a_timeout_and_does_not_follow_redirects(self) -> None:
        client, _ = make_client(one_page_handler([]))
        assert client._http.timeout.read is not None
        assert client._http.timeout.connect is not None
        assert client._http.follow_redirects is False


class TestPagination:
    def test_walks_start_index_until_total_is_covered(self) -> None:
        seen: list[int] = []

        def handler(request: httpx.Request) -> httpx.Response:
            start = int(request.url.params["startIndex"])
            seen.append(start)
            vulns = [vulnerability(f"CVE-2099-{start + i:04d}") for i in range(2)]
            if start == 4:
                vulns = vulns[:1]
            return httpx.Response(200, json=page(vulns, start=start, total=5))

        client, _ = make_client(handler, page_size=2)
        pages = list(client.fetch_product_pages("acme", "widget"))
        assert seen == [0, 2, 4]
        assert sum(len(p["vulnerabilities"]) for p in pages) == 5

    def test_empty_page_before_total_is_an_error_not_an_infinite_loop(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page([], start=0, total=10))

        client, _ = make_client(handler)
        with pytest.raises(NvdClientError, match="empty page"):
            list(client.fetch_product_pages("acme", "widget"))

    def test_zero_results_is_fine(self) -> None:
        client, _ = make_client(lambda r: httpx.Response(200, json=page([], total=0)))
        pages = list(client.fetch_product_pages("acme", "widget"))
        assert len(pages) == 1


class TestRateLimitAndBackoff:
    def test_requests_are_spaced_by_the_minimum_interval(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            start = int(request.url.params["startIndex"])
            return httpx.Response(
                200, json=page([vulnerability(f"CVE-2099-{start:04d}")], start=start, total=3)
            )

        client, time = make_client(handler, api_key=SECRET, page_size=1)
        list(client.fetch_product_pages("acme", "widget"))
        assert time.sleeps == [1.0, 1.0]  # three requests, two gaps

    def test_retries_403_with_exponential_backoff_then_succeeds(self) -> None:
        responses = iter([403, 403, 200])

        def handler(request: httpx.Request) -> httpx.Response:
            code = next(responses)
            return httpx.Response(code, json=page([], total=0) if code == 200 else {})

        client, time = make_client(handler, min_interval_s=0.0)
        list(client.fetch_product_pages("acme", "widget"))
        assert time.sleeps == [2.0, 4.0]

    def test_honours_retry_after(self) -> None:
        responses = iter([429, 200])

        def handler(request: httpx.Request) -> httpx.Response:
            if next(responses) == 429:
                return httpx.Response(429, headers={"Retry-After": "17"})
            return httpx.Response(200, json=page([], total=0))

        client, time = make_client(handler, min_interval_s=0.0)
        list(client.fetch_product_pages("acme", "widget"))
        assert time.sleeps == [17.0]

    def test_retries_network_timeouts(self) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ReadTimeout("slow", request=request)
            return httpx.Response(200, json=page([], total=0))

        client, time = make_client(handler, min_interval_s=0.0)
        list(client.fetch_product_pages("acme", "widget"))
        assert calls["n"] == 2
        assert time.sleeps == [2.0]

    def test_gives_up_after_max_retries_without_leaking_the_key(self) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(503)

        client, _ = make_client(handler, api_key=SECRET, min_interval_s=0.0, max_retries=3)
        with pytest.raises(NvdClientError) as info:
            list(client.fetch_product_pages("acme", "widget"))
        assert calls["n"] == 4  # first try + 3 retries
        assert SECRET not in str(info.value)
        assert "503" in str(info.value)

    def test_backoff_is_capped(self) -> None:
        client, time = make_client(lambda r: httpx.Response(503), min_interval_s=0.0, max_retries=8)
        with pytest.raises(NvdClientError):
            list(client.fetch_product_pages("acme", "widget"))
        assert max(time.sleeps) == 60.0


class TestBadResponses:
    @pytest.mark.parametrize("status", [400, 404])
    def test_client_errors_are_not_retried(self, status: int) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(status, headers={"message": "Invalid cpe"})

        client, time = make_client(handler)
        with pytest.raises(NvdClientError, match=str(status)):
            list(client.fetch_product_pages("acme", "widget"))
        assert calls["n"] == 1
        assert time.sleeps == []

    def test_redirects_are_errors_not_followed(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "https://evil.invalid/"})

        client, _ = make_client(handler, api_key=SECRET)
        with pytest.raises(NvdClientError, match="302"):
            list(client.fetch_product_pages("acme", "widget"))

    @pytest.mark.parametrize(
        "response",
        [
            httpx.Response(200, content=b"<html>not json</html>"),
            httpx.Response(200, json=["a", "list"]),
            httpx.Response(200, json={"vulnerabilities": "nope", "totalResults": 1}),
            httpx.Response(200, json={"vulnerabilities": [], "totalResults": "1"}),
            httpx.Response(200, json={"totalResults": 1}),
        ],
    )
    def test_malformed_200_responses_raise_a_clean_error(self, response: httpx.Response) -> None:
        client, _ = make_client(lambda r: response)
        with pytest.raises(NvdClientError):
            list(client.fetch_product_pages("acme", "widget"))

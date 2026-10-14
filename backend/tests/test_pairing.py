"""Item 4: one-time pairing codes. Expiry, single use, lockout, origin rules, device tokens."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.main import create_app
from app.pairing import (
    ALPHABET,
    CODE_LENGTH,
    PairingManager,
    create_device_token,
    device_token_valid,
    format_code,
    normalize,
)
from tests.conftest import AUTH_HEADERS, EXTENSION_ORIGIN, make_settings


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def manager(clock: Clock) -> PairingManager:
    return PairingManager(clock=clock)


class TestCodes:
    def test_shape_and_alphabet(self, manager: PairingManager) -> None:
        code = manager.issue()
        assert len(code) == CODE_LENGTH and set(code) <= set(ALPHABET)
        assert not set("0O1IL") & set(ALPHABET)
        assert (
            len(format_code(code)) == CODE_LENGTH + 1
            and normalize(format_code(code).lower()) == code
        )

    def test_the_right_code_works_once(self, manager: PairingManager) -> None:
        code = manager.issue()
        assert manager.redeem(code).ok
        again = manager.redeem(code)
        assert not again.ok and again.reason == "used"
        assert manager.current() is None

    def test_input_is_forgiving_about_case_spaces_and_dashes(self, manager: PairingManager) -> None:
        code = manager.issue()
        assert manager.redeem(f" {code[:4].lower()} - {code[4:].lower()} ").ok

    def test_a_wrong_code_fails_and_does_not_burn_the_real_one(
        self, manager: PairingManager
    ) -> None:
        code = manager.issue()
        wrong = "ZZZZZZZZ" if code != "ZZZZZZZZ" else "YYYYYYYY"
        result = manager.redeem(wrong)
        assert not result.ok and result.reason == "wrong"
        assert manager.redeem(code).ok

    def test_it_expires(self, manager: PairingManager, clock: Clock) -> None:
        code = manager.issue()
        assert manager.current() is not None
        clock.advance(301)
        assert manager.current() is None
        result = manager.redeem(code)
        assert not result.ok and result.reason == "expired"

    def test_no_code_issued(self, manager: PairingManager) -> None:
        assert manager.redeem("ABCDEFGH").reason == "no_code"

    def test_issuing_a_new_code_kills_the_old_one(self, manager: PairingManager) -> None:
        first = manager.issue()
        second = manager.issue()
        if first != second:
            assert manager.redeem(first).reason == "wrong"
        assert manager.redeem(second).ok


class TestLockoutAndRateLimit:
    def test_five_wrong_tries_lock_out_even_the_correct_code(
        self, manager: PairingManager, clock: Clock
    ) -> None:
        code = manager.issue()
        for _ in range(4):
            assert manager.redeem("AAAAAAAA").reason in ("wrong", "no_code")
        locked = manager.redeem("AAAAAAAA")
        assert locked.reason == "locked" and locked.retry_after >= 300
        assert manager.redeem(code).reason == "locked", (
            "the right code must not work while locked out"
        )
        assert manager.locked_for() > 0
        with pytest.raises(PermissionError):
            manager.issue()
        clock.advance(301)
        assert manager.locked_for() == 0
        fresh = manager.issue()
        assert fresh and manager.redeem(fresh).ok

    def test_the_code_that_was_locked_out_is_dead(
        self, manager: PairingManager, clock: Clock
    ) -> None:
        code = manager.issue()
        for _ in range(5):
            manager.redeem("AAAAAAAA")
        clock.advance(301)
        assert manager.redeem(code).reason == "no_code"

    def test_attempts_are_rate_limited_per_minute(self, clock: Clock) -> None:
        manager = PairingManager(clock=clock, max_failures=1000, max_per_minute=10)
        manager.issue()
        results = [manager.redeem("AAAAAAAA") for _ in range(12)]
        assert [r.reason for r in results].count("rate_limited") == 2
        clock.advance(61)
        assert manager.redeem("AAAAAAAA").reason == "wrong"


# --------------------------------------------------------------------------- over HTTP


@pytest.fixture
def app_client(tmp_path: Path) -> Iterator[TestClient]:
    app = create_app(make_settings(tmp_path))
    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 50000)) as c:
        yield c


def current_code(client: TestClient) -> str:
    return str(client.app.state.pairing.current()[0])  # type: ignore[attr-defined]


def redeem(client: TestClient, code: str, origin: str | None = EXTENSION_ORIGIN) -> Any:
    headers = {"Origin": origin} if origin else {}
    return client.post("/api/pair/redeem", json={"code": code}, headers=headers)


class TestPairPage:
    def test_the_local_user_sees_the_code(self, app_client: TestClient) -> None:
        response = app_client.get("/pair")
        assert response.status_code == 200
        code = current_code(app_client)
        assert f'data-code="{code}"' in response.text and format_code(code) in response.text
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]

    def test_a_web_page_or_a_foreign_host_is_refused(self, app_client: TestClient) -> None:
        assert (
            app_client.get("/pair", headers={"Origin": "https://evil.example"}).status_code == 403
        )
        assert app_client.get("/pair", headers={"Host": "evil.example"}).status_code == 403
        assert (
            app_client.get("/pair", headers={"Host": "127.0.0.1.evil.example:8000"}).status_code
            == 403
        )

    def test_a_non_loopback_client_is_refused(self, tmp_path: Path) -> None:
        app = create_app(make_settings(tmp_path))
        with TestClient(app, base_url="http://127.0.0.1:8000", client=("203.0.113.9", 1)) as remote:
            assert remote.get("/pair").status_code == 403

    def test_no_cors_grant_for_the_page(self, app_client: TestClient) -> None:
        response = app_client.get("/pair", headers={"Origin": EXTENSION_ORIGIN})
        assert response.status_code == 403  # an Origin header is never accepted on this page
        assert "access-control-allow-origin" not in app_client.get("/pair").headers

    def test_ipv6_loopback_host_is_accepted(self, app_client: TestClient) -> None:
        assert app_client.get("/pair", headers={"Host": "[::1]:8000"}).status_code == 200


class TestRedeemEndpoint:
    def test_the_extension_exchanges_the_code_for_a_device_token(
        self, app_client: TestClient
    ) -> None:
        response = redeem(app_client, current_code(app_client))
        assert response.status_code == 200
        body = response.json()
        assert body["token_type"] == "bearer" and len(body["token"]) >= 32
        token_headers = {"Authorization": f"Bearer {body['token']}"}
        assert app_client.get("/api/projects/default", headers=token_headers).status_code == 200
        assert (
            app_client.post(
                "/api/session", json={"project_id": "default"}, headers=token_headers
            ).status_code
            == 200
        )
        assert response.headers["cache-control"] == "no-store"

    def test_the_token_is_stored_only_as_a_hash(self, app_client: TestClient) -> None:
        token = redeem(app_client, current_code(app_client)).json()["token"]
        engine = app_client.app.state.engine  # type: ignore[attr-defined]
        with engine.connect() as conn:
            rows = [r[0] for r in conn.execute(text("SELECT token_hash FROM device_token"))]
        assert len(rows) == 1 and token not in rows[0] and len(rows[0]) == 64
        assert device_token_valid(engine, token) and not device_token_valid(engine, token + "x")

    def test_single_use_over_http(self, app_client: TestClient) -> None:
        code = current_code(app_client)
        assert redeem(app_client, code).status_code == 200
        second = redeem(app_client, code)
        assert second.status_code == 401 and second.json()["reason"] == "used"

    def test_a_wrong_code_is_401_and_five_lock_out_with_429(self, app_client: TestClient) -> None:
        code = current_code(app_client)
        wrong = "ZZZZZZZZ" if code != "ZZZZZZZZ" else "YYYYYYYY"
        statuses = [redeem(app_client, wrong).status_code for _ in range(5)]
        assert statuses == [401, 401, 401, 401, 429]
        locked = redeem(app_client, code)
        assert locked.status_code == 429 and locked.headers["retry-after"]
        assert locked.json()["reason"] == "locked"

    def test_only_the_extension_origin_may_redeem(self, app_client: TestClient) -> None:
        code = current_code(app_client)
        for origin in (
            None,
            "https://evil.example",
            "http://localhost:8000",
            "chrome-extension://other",
        ):
            assert redeem(app_client, code, origin).status_code == 403
        assert redeem(app_client, code).status_code == 200  # the refusals did not burn the code

    def test_failures_are_audited_without_the_code(self, app_client: TestClient) -> None:
        code = current_code(app_client)
        redeem(app_client, "ZZZZZZZZ" if code != "ZZZZZZZZ" else "YYYYYYYY")
        redeem(app_client, code)
        engine = app_client.app.state.engine  # type: ignore[attr-defined]
        with engine.connect() as conn:
            rows = list(
                conn.execute(
                    text("SELECT action, detail FROM audit_log WHERE action LIKE 'pairing_%'")
                )
            )
        assert {r[0] for r in rows} == {"pairing_failed", "pairing_succeeded"}
        assert code not in "".join(str(r[1]) for r in rows)

    def test_the_request_body_is_validated(self, app_client: TestClient) -> None:
        assert (
            app_client.post(
                "/api/pair/redeem", json={}, headers={"Origin": EXTENSION_ORIGIN}
            ).status_code
            == 422
        )
        long = app_client.post(
            "/api/pair/redeem", json={"code": "x" * 100}, headers={"Origin": EXTENSION_ORIGIN}
        )
        assert long.status_code == 422


class TestAuthStillHolds:
    def test_a_device_token_cannot_be_forged_or_expired(self, app_client: TestClient) -> None:
        engine = app_client.app.state.engine  # type: ignore[attr-defined]
        token, _ = create_device_token(engine)
        with engine.begin() as conn:
            conn.execute(text("UPDATE device_token SET expires_at = '2000-01-01 00:00:00'"))
        assert not device_token_valid(engine, token)
        headers = {"Authorization": f"Bearer {token}"}
        assert app_client.get("/api/projects/default", headers=headers).status_code == 401
        assert (
            app_client.get(
                "/api/projects/default", headers={"Authorization": "Bearer forged"}
            ).status_code
            == 401
        )

    def test_the_static_token_path_still_works(self, app_client: TestClient) -> None:
        assert app_client.get("/api/projects/default", headers=AUTH_HEADERS).status_code == 200

    def test_every_other_route_still_needs_auth(self, app_client: TestClient) -> None:
        for method, path in (
            ("GET", "/api/projects/default"),
            ("PUT", "/api/projects/default/scope"),
            ("GET", "/api/projects/default/findings"),
            ("GET", "/api/projects/default/export"),
            ("GET", "/api/comparison"),
            ("POST", "/api/session"),
            ("POST", "/api/projects"),
        ):
            assert app_client.request(method, path, json={}).status_code == 401, path

    def test_a_session_token_cannot_be_used_to_pair_or_mint(self, app_client: TestClient) -> None:
        session = app_client.post(
            "/api/session", json={"project_id": "default"}, headers=AUTH_HEADERS
        ).json()
        headers = {"Authorization": f"Bearer {session['token']}"}
        assert (
            app_client.post(
                "/api/session", json={"project_id": "default"}, headers=headers
            ).status_code
            == 401
        )

    def test_the_code_is_shown_in_the_console_at_start(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with TestClient(create_app(make_settings(tmp_path))) as c:
            code = c.app.state.pairing.current()[0]  # type: ignore[attr-defined]
        out = capsys.readouterr().out
        assert "PAIRING CODE" in out and format_code(code) in out and "/pair" in out

    def test_pairing_can_be_switched_off(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with TestClient(
            create_app(make_settings(tmp_path, pairing_enabled=False)),
            base_url="http://127.0.0.1:8000",
            client=("127.0.0.1", 1),
        ) as c:
            assert c.app.state.pairing.current() is None  # type: ignore[attr-defined]
            assert "PAIRING CODE" not in capsys.readouterr().out

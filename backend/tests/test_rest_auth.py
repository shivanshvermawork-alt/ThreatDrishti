"""REST authentication (Phase 5): every endpoint except /health needs the bearer token."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app.auth import PUBLIC_PATHS, require_api_token, require_auth, resolve_api_token
from app.main import create_app
from app.security import create_session_token
from tests.conftest import AUTH_HEADERS, TEST_API_TOKEN, TEST_JWT_SECRET, make_settings


def _dependency_calls(dependant: Any) -> set[Any]:
    calls: set[Any] = set()
    for dep in dependant.dependencies:
        calls.add(dep.call)
        calls |= _dependency_calls(dep)
    return calls


def _rest_routes(app: Any) -> list[APIRoute]:
    """All HTTP routes, including those mounted through ``include_router``.

    FastAPI 0.143 keeps included routers as ``_IncludedRouter`` objects instead of copying their
    routes into ``app.routes``, so a plain ``isinstance(route, APIRoute)`` scan would see only
    ``/health`` and pass vacuously. The router-level dependency is already part of each route's
    ``dependant``, which is what the auth check inspects.
    """
    found: list[APIRoute] = []

    def walk(routes: Any) -> None:
        for route in routes:
            nested = getattr(route, "original_router", None)
            if nested is not None:
                walk(nested.routes)
            elif isinstance(route, APIRoute):
                found.append(route)

    walk(app.routes)
    return found


# Every protected route with a concrete URL (path parameters filled in). If a route is added, the
# structural test below fails until it sits behind auth; this list is what the functional test uses.
def _concrete(route: APIRoute) -> str:
    return (
        route.path.replace("{project_id}", "default")
        if "{project_id}" in route.path
        else route.path
    )


class TestRoutesAreProtected:
    def test_every_route_except_health_has_an_auth_dependency(self, settings: Any) -> None:
        """Fails when someone adds a route without ``require_auth`` / ``require_api_token``."""
        app = create_app(settings)
        routes = _rest_routes(app)
        assert {r.path for r in routes} >= {
            "/health",
            "/api/session",
            "/api/projects",
            "/api/projects/{project_id}",
            "/api/projects/{project_id}/scope",
            "/api/projects/{project_id}/findings",
            "/api/projects/{project_id}/export",
        }, "the route scan is not seeing the routers"
        unprotected = [
            f"{sorted(r.methods or [])} {r.path}"
            for r in routes
            if r.path not in PUBLIC_PATHS
            and not ({require_auth, require_api_token} & _dependency_calls(r.dependant))
        ]
        assert not unprotected, f"routes without authentication: {unprotected}"

    def test_the_only_public_routes_are_the_documented_three(self, settings: Any) -> None:
        # /health (liveness), /pair (local-only page showing the one-time code) and /api/pair/redeem
        # (authenticates by that code); each guard is tested in test_pairing.py
        assert {"/health", "/pair", "/api/pair/redeem"} == PUBLIC_PATHS
        public = {r.path for r in _rest_routes(create_app(settings))} & PUBLIC_PATHS
        assert public == PUBLIC_PATHS

    def test_no_interactive_docs_or_openapi_are_served(self, settings: Any) -> None:
        app = create_app(settings)
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert path not in {getattr(r, "path", None) for r in app.routes}
        with TestClient(app) as anon:
            assert anon.get("/openapi.json").status_code == 404

    def test_a_new_unauthenticated_route_would_be_caught(self, settings: Any) -> None:
        app = create_app(settings)

        @app.get("/api/oops")
        async def oops() -> dict[str, bool]:  # pragma: no cover - never called
            return {"oops": True}

        @app.get("/api/nested")
        async def nested() -> dict[str, bool]:  # pragma: no cover - never called
            return {"nested": True}

        unprotected = [
            r.path
            for r in _rest_routes(app)
            if r.path not in PUBLIC_PATHS
            and not ({require_auth, require_api_token} & _dependency_calls(r.dependant))
        ]
        assert sorted(unprotected) == ["/api/nested", "/api/oops"]

    def test_every_route_answers_401_without_a_token(self, settings: Any) -> None:
        app = create_app(settings)
        routes = [r for r in _rest_routes(app) if r.path not in PUBLIC_PATHS]
        with TestClient(app) as anon:
            for route in routes:
                for method in route.methods or []:
                    response = anon.request(method, _concrete(route), json={})
                    assert response.status_code == 401, f"{method} {route.path}"
                    assert response.headers["www-authenticate"] == "Bearer"


class TestTokens:
    def test_health_needs_no_token(self, anon_client: TestClient) -> None:
        assert anon_client.get("/health").status_code == 200

    @pytest.mark.parametrize(
        "headers",
        [
            {},
            {"Authorization": "Bearer wrong-token-" + "z" * 30},
            {"Authorization": "Basic " + TEST_API_TOKEN},
            {"Authorization": "Bearer"},
            {"Authorization": "Bearer "},
            {"Authorization": TEST_API_TOKEN},
            {"Authorization": "Bearer " + TEST_API_TOKEN[:-1]},
            {"Authorization": "Bearer " + TEST_API_TOKEN + "x"},
        ],
    )
    def test_missing_or_wrong_token_is_401(
        self, anon_client: TestClient, headers: dict[str, str]
    ) -> None:
        response = anon_client.get("/api/projects/default", headers=headers)
        assert response.status_code == 401
        assert TEST_API_TOKEN not in response.text

    def test_valid_token_is_200(self, anon_client: TestClient) -> None:
        response = anon_client.get("/api/projects/default", headers=AUTH_HEADERS)
        assert response.status_code == 200

    def test_scheme_is_case_insensitive(self, anon_client: TestClient) -> None:
        headers = {"Authorization": f"bearer {TEST_API_TOKEN}"}
        assert anon_client.get("/api/projects/default", headers=headers).status_code == 200

    def test_session_endpoint_needs_the_pairing_token(self, anon_client: TestClient) -> None:
        body = {"project_id": "default"}
        assert anon_client.post("/api/session", json=body).status_code == 401
        assert anon_client.post("/api/session", json=body, headers=AUTH_HEADERS).status_code == 200

    def test_a_session_jwt_cannot_mint_more_sessions_or_projects(
        self, anon_client: TestClient
    ) -> None:
        jwt = anon_client.post(
            "/api/session", json={"project_id": "default"}, headers=AUTH_HEADERS
        ).json()["token"]
        bearer = {"Authorization": f"Bearer {jwt}"}
        assert (
            anon_client.post(
                "/api/session", json={"project_id": "default"}, headers=bearer
            ).status_code
            == 401
        )
        assert (
            anon_client.post("/api/projects", json={"name": "x"}, headers=bearer).status_code == 401
        )


class TestSessionTokens:
    def _jwt(self, client: TestClient, project_id: str = "default") -> dict[str, str]:
        token = client.post(
            "/api/session", json={"project_id": project_id}, headers=AUTH_HEADERS
        ).json()["token"]
        return {"Authorization": f"Bearer {token}"}

    def test_a_session_token_works_on_its_own_project(self, anon_client: TestClient) -> None:
        bearer = self._jwt(anon_client)
        assert anon_client.get("/api/projects/default", headers=bearer).status_code == 200
        assert anon_client.get("/api/projects/default/findings", headers=bearer).status_code == 200
        assert anon_client.get("/api/projects/default/export", headers=bearer).status_code == 200

    def test_a_session_token_is_403_on_another_project(self, anon_client: TestClient) -> None:
        other = anon_client.post(
            "/api/projects", json={"name": "other"}, headers=AUTH_HEADERS
        ).json()["id"]
        bearer = self._jwt(anon_client)
        for method, path in (
            ("GET", f"/api/projects/{other}"),
            ("PUT", f"/api/projects/{other}/scope"),
            ("GET", f"/api/projects/{other}/findings"),
            ("GET", f"/api/projects/{other}/export"),
        ):
            response = anon_client.request(method, path, headers=bearer, json={})
            assert response.status_code == 403, path

    def test_an_expired_or_foreign_session_token_is_401(self, anon_client: TestClient) -> None:
        long_ago = datetime.now(UTC) - timedelta(hours=3)
        expired, _ = create_session_token("default", "sid", TEST_JWT_SECRET, 60, now=long_ago)
        forged, _ = create_session_token("default", "sid", "another-secret-" + "q" * 30, 600)
        for token in (expired, forged):
            response = anon_client.get(
                "/api/projects/default", headers={"Authorization": f"Bearer {token}"}
            )
            assert response.status_code == 401


class TestApiTokenSource:
    def test_a_configured_token_wins(self, tmp_path: Path) -> None:
        settings = make_settings(tmp_path, api_token_file=tmp_path / "token")
        assert resolve_api_token(settings) == TEST_API_TOKEN
        assert not (tmp_path / "token").exists()

    def test_an_empty_token_creates_and_reuses_a_file(self, tmp_path: Path) -> None:
        path = tmp_path / "api_token"
        settings = make_settings(tmp_path, api_token="", api_token_file=path)
        first = resolve_api_token(settings)
        assert len(first) >= 24 and path.read_text(encoding="utf-8").strip() == first
        assert resolve_api_token(settings) == first

    def test_a_too_short_configured_token_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="API_TOKEN"):
            make_settings(tmp_path, api_token="short")

    def test_the_file_token_authenticates_the_app(self, tmp_path: Path) -> None:
        path = tmp_path / "api_token"
        settings = make_settings(tmp_path, api_token="", api_token_file=path)
        with TestClient(create_app(settings)) as anon:
            token = path.read_text(encoding="utf-8").strip()
            assert anon.get("/api/projects/default").status_code == 401
            ok = anon.get("/api/projects/default", headers={"Authorization": f"Bearer {token}"})
            assert ok.status_code == 200

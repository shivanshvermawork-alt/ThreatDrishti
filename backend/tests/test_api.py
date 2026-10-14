"""REST endpoints: health, session issuing, projects/scope, CORS, settings."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import EXTENSION_ORIGIN, Settings
from app.security import verify_token
from tests.conftest import TEST_JWT_SECRET, make_settings


class TestHealth:
    def test_health(self, client: TestClient) -> None:
        response = client.get("/health")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert body["database"] == "ok"
        assert body["protocol_version"] == 1
        assert body["llm_provider"] == "mock"
        assert body["jwt_secret_ephemeral"] is False
        assert "key" not in str(body).lower()


class TestSession:
    def test_issues_a_verifiable_short_lived_token(self, client: TestClient) -> None:
        response = client.post("/api/session", json={"project_id": "default"})
        assert response.status_code == 200
        body = response.json()
        assert body["token_type"] == "bearer"
        assert body["ttl_seconds"] == 600
        claims = verify_token(body["token"], TEST_JWT_SECRET)
        assert claims.project_id == "default"
        assert claims.session_id == body["session_id"]

    def test_each_call_creates_a_new_session(self, client: TestClient) -> None:
        first = client.post("/api/session", json={"project_id": "default"}).json()
        second = client.post("/api/session", json={"project_id": "default"}).json()
        assert first["session_id"] != second["session_id"]

    def test_unknown_project_is_404(self, client: TestClient) -> None:
        response = client.post("/api/session", json={"project_id": "nope"})
        assert response.status_code == 404

    @pytest.mark.parametrize(
        "body", [{}, {"project_id": ""}, {"project_id": 5}, {"project_id": "default", "x": 1}]
    )
    def test_bad_bodies_are_422(self, client: TestClient, body: dict[str, object]) -> None:
        assert client.post("/api/session", json=body).status_code == 422


class TestProjects:
    def test_default_project_exists_with_empty_scope(self, client: TestClient) -> None:
        body = client.get("/api/projects/default").json()
        assert body["scope"] == {"allowed_domains": [], "allowed_cidrs": []}

    def test_create_and_update_scope(self, client: TestClient) -> None:
        created = client.post(
            "/api/projects",
            json={
                "name": "Lab",
                "scope": {"allowed_domains": ["Example.com"], "allowed_cidrs": ["10.0.0.0/24"]},
            },
        )
        assert created.status_code == 201
        project = created.json()
        assert project["scope"]["allowed_domains"] == ["example.com"]

        updated = client.put(
            f"/api/projects/{project['id']}/scope",
            json={"allowed_domains": ["*.lab.example.org"], "allowed_cidrs": []},
        )
        assert updated.status_code == 200
        assert updated.json()["scope"]["allowed_domains"] == ["*.lab.example.org"]
        assert client.get(f"/api/projects/{project['id']}").json()["scope"]["allowed_cidrs"] == []

    @pytest.mark.parametrize(
        "scope",
        [
            {"allowed_domains": ["com"]},
            {"allowed_domains": ["*"]},
            {"allowed_cidrs": ["0.0.0.0/0"]},
            {"allowed_cidrs": ["10.0.0.5/24"]},
            {"allow_all": True},
        ],
    )
    def test_dangerous_or_malformed_scope_is_rejected(
        self, client: TestClient, scope: dict[str, object]
    ) -> None:
        assert client.put("/api/projects/default/scope", json=scope).status_code == 422
        assert client.post("/api/projects", json={"name": "x", "scope": scope}).status_code == 422

    def test_unknown_project(self, client: TestClient) -> None:
        assert client.get("/api/projects/nope").status_code == 404
        assert client.put("/api/projects/nope/scope", json={}).status_code == 404


class TestCors:
    def _preflight(self, client: TestClient, origin: str):
        return client.options(
            "/api/session",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )

    @pytest.mark.parametrize(
        "origin",
        [EXTENSION_ORIGIN],
    )
    def test_allowed_origins(self, client: TestClient, origin: str) -> None:
        response = self._preflight(client, origin)
        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == origin

    @pytest.mark.parametrize(
        "origin",
        [
            "https://evil.example",
            "http://localhost.evil.example",
            "http://evil.example:8000",
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "null",
            "https://localhost:8000",
            # Phase 5: web pages never get CORS, not even from localhost
            "http://localhost:8000",
            "http://127.0.0.1:5173",
            "http://localhost",
        ],
    )
    def test_other_origins_get_no_cors_grant(self, client: TestClient, origin: str) -> None:
        response = self._preflight(client, origin)
        assert "access-control-allow-origin" not in response.headers

    def test_simple_get_from_foreign_origin_is_not_readable(self, client: TestClient) -> None:
        response = client.get("/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in response.headers


class TestSettings:
    def test_short_jwt_secret_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError, match="at least 32"):
            make_settings(tmp_path, jwt_secret="short")

    def test_empty_jwt_secret_gets_an_ephemeral_one(self, tmp_path: Path) -> None:
        settings = make_settings(tmp_path, jwt_secret="")
        assert settings.jwt_secret_is_ephemeral
        assert len(settings.jwt_secret.get_secret_value()) >= 32

    def test_gemini_requires_a_key(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError, match="GEMINI_API_KEY"):
            make_settings(tmp_path, llm_provider="gemini", gemini_api_key="")

    def test_origins_are_parsed_from_a_comma_separated_string(self, tmp_path: Path) -> None:
        settings = make_settings(tmp_path, allowed_origins=" http://a.test/ ,http://b.test ,, ")
        assert settings.allowed_origins == ["http://a.test", "http://b.test"]

    def test_empty_origins_fall_back_to_defaults(self, tmp_path: Path) -> None:
        assert EXTENSION_ORIGIN in make_settings(tmp_path, allowed_origins="").allowed_origins

    def test_secrets_do_not_appear_in_repr(self, tmp_path: Path) -> None:
        settings = make_settings(tmp_path, gemini_api_key="AIza-super-secret")
        assert "AIza-super-secret" not in repr(settings)
        assert TEST_JWT_SECRET not in repr(settings)
        assert isinstance(settings, Settings)

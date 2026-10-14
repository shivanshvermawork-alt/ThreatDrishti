"""Shared fixtures. Tests never read the developer's real .env or database."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from app.config import Settings
from app.db import create_db_engine, init_db
from app.main import create_app

TEST_JWT_SECRET = "test-secret-" + "x" * 40
EXTENSION_ORIGIN = "chrome-extension://jobgkjliebahfknejfcfapcgimfhcpdp"


def make_settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "jwt_secret": TEST_JWT_SECRET,
        "database_url": f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        "llm_provider": "mock",
        "gemini_api_key": "",
        "nvd_api_key": "",
        "session_ttl_seconds": 600,
        "ws_idle_timeout_seconds": 30,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    """A bare engine on a fresh database file (WAL needs a real file, not :memory:)."""
    eng = create_db_engine(f"sqlite:///{(tmp_path / 'engine.db').as_posix()}")
    init_db(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    """A TestClient with the lifespan running (creates the DB and seeds the default project)."""
    with TestClient(create_app(settings)) as test_client:
        yield test_client

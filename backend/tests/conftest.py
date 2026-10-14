"""Shared fixtures. Tests never read the developer's real .env or database."""

from __future__ import annotations

import hashlib
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db import create_db_engine, init_db
from app.main import create_app
from app.models import NvdSyncState
from app.nvd.snapshot import DEFAULT_SNAPSHOT_DIR, list_snapshot_files
from app.nvd.sync import load_snapshots

TEST_JWT_SECRET = "test-secret-" + "x" * 40
TEST_API_TOKEN = "test-api-token-" + "y" * 30
AUTH_HEADERS = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
EXTENSION_ORIGIN = "chrome-extension://jobgkjliebahfknejfcfapcgimfhcpdp"


def make_settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "jwt_secret": TEST_JWT_SECRET,
        "api_token": TEST_API_TOKEN,
        "database_url": f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        "llm_provider": "mock",
        "agent_enabled": False,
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
    """A TestClient with the lifespan running (creates the DB and seeds the default project).

    It sends the REST pairing token by default; use ``anon_client`` to test without credentials.
    """
    with TestClient(create_app(settings), headers=AUTH_HEADERS) as test_client:
        yield test_client


@pytest.fixture
def anon_client(settings: Settings) -> Iterator[TestClient]:
    """A TestClient that sends no credentials."""
    with TestClient(create_app(settings)) as test_client:
        yield test_client


# --------------------------------------------------------------------------- no network in tests

_LOOPBACK = {"127.0.0.1", "::1", "localhost", "0.0.0.0", ""}  # noqa: S104 - comparison only


class NetworkBlockedError(RuntimeError):
    """A test tried to reach the network. Fixtures and mocks exist for that."""


def _host_of(address: Any) -> str:
    if isinstance(address, tuple) and address:
        return str(address[0])
    return str(address)


@pytest.fixture(autouse=True)
def _block_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test runs with outbound sockets blocked; loopback stays open (ASGI/event loop).

    A test that really needs the network must say so with ``@pytest.mark.allow_network`` (there
    are none). Any accidental call to NVD, crt.sh, Shodan or a target fails loudly here.
    """
    if request.node.get_closest_marker("allow_network"):
        return
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_getaddrinfo = socket.getaddrinfo

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        if _host_of(address) not in _LOOPBACK:
            raise NetworkBlockedError(f"network blocked in tests: connect to {_host_of(address)}")
        return real_connect(self, address)

    def guarded_connect_ex(self: socket.socket, address: Any) -> Any:
        if _host_of(address) not in _LOOPBACK:
            raise NetworkBlockedError(f"network blocked in tests: connect to {_host_of(address)}")
        return real_connect_ex(self, address)

    def guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        if host is not None and _host_of(host) not in _LOOPBACK:
            raise NetworkBlockedError(f"network blocked in tests: DNS lookup of {host!r}")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)


# --------------------------------------------------------------------------- real NVD snapshot

SNAPSHOT_CACHE_DIR = Path(__file__).parent / ".snapshot_cache"
SNAPSHOT_SKIP_MESSAGE = (
    "no NVD snapshot in data/nvd_snapshot/ - run: "
    r"cd backend; ..\.venv\Scripts\python.exe -m app.nvd sync --save-snapshot"
)


def _snapshot_signature(files: list[Path]) -> str:
    digest = hashlib.sha256(b"snapshot-cache-v1")
    for path in files:
        stat = path.stat()
        digest.update(f"{path.name}:{stat.st_size}:{stat.st_mtime_ns}".encode())
    return digest.hexdigest()[:16]


def _is_loaded(engine: Engine) -> bool:
    with Session(engine) as session:
        return session.execute(select(NvdSyncState)).first() is not None


@pytest.fixture(scope="session")
def snapshot_engine() -> Iterator[Engine]:
    """The real NVD snapshot loaded into a database; skips when there is no snapshot.

    Cached on disk, keyed by the snapshot files' sizes and mtimes, so only the first run after a
    new sync pays the load time.
    """
    files = list_snapshot_files(DEFAULT_SNAPSHOT_DIR)
    if not files:
        pytest.skip(SNAPSHOT_SKIP_MESSAGE)
    SNAPSHOT_CACHE_DIR.mkdir(exist_ok=True)
    path = SNAPSHOT_CACHE_DIR / f"snapshot-{_snapshot_signature(files)}.db"
    engine = create_db_engine(f"sqlite:///{path.as_posix()}")
    init_db(engine)
    if not _is_loaded(engine):
        results = load_snapshots(engine, DEFAULT_SNAPSHOT_DIR, log=lambda _m: None)
        failed = [f"{r.vendor}:{r.product}: {r.note}" for r in results if not r.ok]
        assert not failed, f"snapshot files failed to load: {failed}"
    for stale in SNAPSHOT_CACHE_DIR.glob("snapshot-*.db*"):
        if not stale.name.startswith(path.name):
            stale.unlink(missing_ok=True)
    yield engine
    engine.dispose()

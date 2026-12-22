"""Per-call runtime for tool handlers: which database, which recon mode, which fixtures.

Handlers take only their validated input, so anything environmental comes from here. The agent
loop (and tests) install a runtime with ``use_runtime``; outside of that a default one is built
lazily from settings (the CLI path). A ``ContextVar`` keeps concurrent sessions apart.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import Engine

from app.config import Settings, get_settings
from app.db import create_db_engine, init_db
from app.recon.fixtures import DEFAULT_FIXTURES_DIR
from app.scope import ScopeValidator


@dataclass(frozen=True, slots=True)
class ToolRuntime:
    engine: Engine
    settings: Settings
    recon_mode: str = "fixture"  # "fixture" | "live"
    fixtures_dir: Path = DEFAULT_FIXTURES_DIR
    fixture_target: str | None = None
    """Which evaluation/fixtures/<target>/ directory fixture-mode tools read."""
    scope: ScopeValidator | None = None
    """The project scope; tools use it to tag names as in_scope/out_of_scope."""


_current: ContextVar[ToolRuntime | None] = ContextVar("tool_runtime", default=None)
_default: ToolRuntime | None = None


@contextmanager
def use_runtime(runtime: ToolRuntime) -> Iterator[ToolRuntime]:
    token = _current.set(runtime)
    try:
        yield runtime
    finally:
        _current.reset(token)


def get_runtime() -> ToolRuntime:
    global _default  # noqa: PLW0603 - lazily built process-wide fallback
    runtime = _current.get()
    if runtime is not None:
        return runtime
    if _default is None:
        settings = get_settings()
        engine = create_db_engine(settings.database_url)
        init_db(engine)
        _default = ToolRuntime(
            engine=engine,
            settings=settings,
            recon_mode=settings.recon_mode,
            fixture_target=settings.recon_fixture_target,
        )
    return _default

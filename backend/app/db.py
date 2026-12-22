"""SQLite (WAL) engine, schema creation, and the append-only audit-log guard."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from sqlalchemy import Engine, event, text
from sqlalchemy.engine import URL, make_url
from sqlmodel import Session, SQLModel, create_engine, select
from starlette.concurrency import run_in_threadpool

from app.config import REPO_ROOT
from app.grounding.explain_index import ensure_index
from app.models import (
    DEFAULT_PROJECT_ID,
    SESSION_ACTIVE,
    SESSION_CLOSED,
    AuditLog,
    AuditSession,
    Project,
    utcnow,
)

T = TypeVar("T")

# --------------------------------------------------------------------------- append-only triggers
#
# AuditLog is genuinely append-only at the SQL level:
#   * BEFORE UPDATE  -> abort
#   * BEFORE DELETE  -> abort
#   * BEFORE INSERT with an id that already exists -> abort. Without this, "INSERT OR REPLACE"
#     would silently delete the old row (REPLACE does not fire DELETE triggers by default).
# Limits: someone who can DROP the table or swap the database file is out of scope here.
AUDIT_LOG_TRIGGERS: tuple[str, ...] = (
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_block_update
    BEFORE UPDATE ON audit_log
    BEGIN
        SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE is not permitted');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_block_delete
    BEFORE DELETE ON audit_log
    BEGIN
        SELECT RAISE(ABORT, 'audit_log is append-only: DELETE is not permitted');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_block_replace
    BEFORE INSERT ON audit_log
    WHEN NEW.id IS NOT NULL AND EXISTS (SELECT 1 FROM audit_log WHERE id = NEW.id)
    BEGIN
        SELECT RAISE(ABORT, 'audit_log is append-only: cannot overwrite an existing row');
    END;
    """,
)


def resolve_database_url(url: str) -> URL:
    """Parse the URL and resolve relative sqlite file paths against the repo root.

    Returns a SQLAlchemy ``URL`` object (not a string): rendering it back to text would
    percent-encode Windows drive paths and corrupt them.
    """
    parsed = make_url(url)
    if parsed.drivername.startswith("sqlite") and parsed.database not in (None, "", ":memory:"):
        path = Path(parsed.database)
        if not path.is_absolute():
            parsed = parsed.set(database=str((REPO_ROOT / path).resolve()))
    return parsed


def create_db_engine(database_url: str) -> Engine:
    url = resolve_database_url(database_url)
    is_sqlite = url.drivername.startswith("sqlite")
    engine = create_engine(
        url,
        connect_args={"check_same_thread": False, "timeout": 10} if is_sqlite else {},
    )
    if is_sqlite:

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection: Any, _record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    return engine


def init_db(engine: Engine) -> None:
    """Create tables and install the audit-log triggers. Idempotent."""
    SQLModel.metadata.create_all(engine)
    with engine.begin() as conn:
        for statement in AUDIT_LOG_TRIGGERS:
            conn.execute(text(statement))
    ensure_index(engine)  # FTS5 explanation index (read-only context); skipped if unsupported


def seed_default_project(engine: Engine) -> None:
    """Ensure a ``default`` project exists. Its scope is empty: everything is out of scope."""
    with Session(engine) as session:
        if session.get(Project, DEFAULT_PROJECT_ID) is None:
            session.add(Project(id=DEFAULT_PROJECT_ID, name="Default project"))
            session.commit()


# --------------------------------------------------------------------------- helpers


def write_audit(
    engine: Engine,
    *,
    actor: str,
    action: str,
    detail: dict[str, Any] | None = None,
    project_id: str | None = None,
    session_id: str | None = None,
) -> int:
    """Append one audit row and return its id. Callers must pass already-sanitized ``detail``."""
    row = AuditLog(
        actor=actor,
        action=action,
        detail=detail or {},
        project_id=project_id,
        session_id=session_id,
    )
    with Session(engine) as session:
        session.add(row)
        session.commit()
        session.refresh(row)
        if row.id is None:
            raise RuntimeError("audit row was not assigned an id")
        return row.id


def get_project(engine: Engine, project_id: str) -> Project | None:
    with Session(engine) as session:
        return session.get(Project, project_id)


def create_audit_session(engine: Engine, project_id: str) -> AuditSession:
    row = AuditSession(project_id=project_id)
    with Session(engine) as session:
        session.add(row)
        session.commit()
        session.refresh(row)
    return row


def get_audit_session(engine: Engine, session_id: str) -> AuditSession | None:
    with Session(engine) as session:
        return session.get(AuditSession, session_id)


def close_audit_session(engine: Engine, session_id: str) -> None:
    with Session(engine) as session:
        row = session.get(AuditSession, session_id)
        if row is not None and row.status == SESSION_ACTIVE:
            row.status = SESSION_CLOSED
            row.ended_at = utcnow()
            session.add(row)
            session.commit()


def count_audit_rows(engine: Engine, action: str | None = None) -> int:
    with Session(engine) as session:
        statement = select(AuditLog)
        if action is not None:
            statement = statement.where(AuditLog.action == action)
        return len(session.exec(statement).all())


async def run_db(func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Run a blocking DB helper without stalling the event loop."""
    return await run_in_threadpool(func, *args, **kwargs)

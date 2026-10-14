"""The audit log is genuinely append-only, enforced by SQLite triggers (not by application code)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DatabaseError, IntegrityError
from sqlmodel import Session

from app.db import create_db_engine, init_db, resolve_database_url, write_audit
from app.models import AuditLog


def _fetch(engine: Engine, row_id: int) -> tuple[str, str] | None:
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT action, actor FROM audit_log WHERE id = :i"), {"i": row_id}
        ).first()
    return (row[0], row[1]) if row else None


@pytest.fixture
def row_id(engine: Engine) -> int:
    return write_audit(engine, actor="system", action="original", detail={"k": "v"})


class TestAppendOnly:
    def test_insert_works_and_ids_increase(self, engine: Engine) -> None:
        first = write_audit(engine, actor="system", action="a")
        second = write_audit(engine, actor="system", action="b")
        assert second > first

    def test_update_is_blocked(self, engine: Engine, row_id: int) -> None:
        with pytest.raises(DatabaseError, match="append-only"), engine.begin() as conn:
            conn.execute(
                text("UPDATE audit_log SET action = 'tampered' WHERE id = :i"), {"i": row_id}
            )
        assert _fetch(engine, row_id) == ("original", "system")

    def test_update_of_every_row_is_blocked(self, engine: Engine, row_id: int) -> None:
        with pytest.raises(DatabaseError, match="append-only"), engine.begin() as conn:
            conn.execute(text("UPDATE audit_log SET actor = 'human'"))
        assert _fetch(engine, row_id) == ("original", "system")

    def test_delete_is_blocked(self, engine: Engine, row_id: int) -> None:
        with pytest.raises(DatabaseError, match="append-only"), engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": row_id})
        assert _fetch(engine, row_id) is not None

    def test_delete_all_is_blocked(self, engine: Engine, row_id: int) -> None:
        with pytest.raises(DatabaseError, match="append-only"), engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_log"))
        assert _fetch(engine, row_id) is not None

    def test_insert_or_replace_cannot_overwrite_a_row(self, engine: Engine, row_id: int) -> None:
        """REPLACE deletes the old row without firing DELETE triggers; the insert guard stops it."""
        with pytest.raises(DatabaseError, match="append-only"), engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT OR REPLACE INTO audit_log (id, timestamp, actor, action, detail) "
                    "VALUES (:i, '2026-01-01 00:00:00', 'attacker', 'forged', '{}')"
                ),
                {"i": row_id},
            )
        assert _fetch(engine, row_id) == ("original", "system")

    def test_update_or_replace_is_blocked(self, engine: Engine, row_id: int) -> None:
        with pytest.raises(DatabaseError, match="append-only"), engine.begin() as conn:
            conn.execute(
                text("UPDATE OR REPLACE audit_log SET action = 'x' WHERE id = :i"), {"i": row_id}
            )
        assert _fetch(engine, row_id) == ("original", "system")

    def test_plain_duplicate_id_insert_fails(self, engine: Engine, row_id: int) -> None:
        with pytest.raises((IntegrityError, DatabaseError)), engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO audit_log (id, timestamp, actor, action, detail) "
                    "VALUES (:i, '2026-01-01 00:00:00', 'x', 'dup', '{}')"
                ),
                {"i": row_id},
            )

    def test_orm_modification_is_blocked(self, engine: Engine, row_id: int) -> None:
        with Session(engine) as session:
            row = session.get(AuditLog, row_id)
            assert row is not None
            row.action = "changed-via-orm"
            session.add(row)
            with pytest.raises(DatabaseError, match="append-only"):
                session.commit()

    def test_orm_delete_is_blocked(self, engine: Engine, row_id: int) -> None:
        with Session(engine) as session:
            row = session.get(AuditLog, row_id)
            assert row is not None
            session.delete(row)
            with pytest.raises(DatabaseError, match="append-only"):
                session.commit()

    def test_ids_are_never_reused(self, engine: Engine) -> None:
        """AUTOINCREMENT: even if a row could vanish, its id would not be handed out again."""
        with engine.connect() as conn:
            sql = conn.execute(
                text("SELECT sql FROM sqlite_master WHERE name = 'audit_log'")
            ).scalar_one()
        assert "AUTOINCREMENT" in sql.upper()

    def test_triggers_survive_re_initialisation(self, engine: Engine, row_id: int) -> None:
        init_db(engine)  # idempotent
        with pytest.raises(DatabaseError, match="append-only"), engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_log"))

    def test_triggers_exist(self, engine: Engine) -> None:
        with engine.connect() as conn:
            names = {
                r[0]
                for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type = 'trigger'"))
            }
        assert {
            "audit_log_block_update",
            "audit_log_block_delete",
            "audit_log_block_replace",
        } <= names


class TestSqliteConfiguration:
    def test_wal_mode_and_foreign_keys_are_enabled(self, engine: Engine) -> None:
        with engine.connect() as conn:
            assert conn.execute(text("PRAGMA journal_mode")).scalar_one() == "wal"
            assert conn.execute(text("PRAGMA foreign_keys")).scalar_one() == 1

    def test_all_four_tables_exist(self, engine: Engine) -> None:
        with engine.connect() as conn:
            tables = {
                r[0]
                for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
            }
        assert {"project", "audit_session", "finding", "audit_log"} <= tables

    def test_relative_sqlite_paths_resolve_against_repo_root(self) -> None:
        resolved = resolve_database_url("sqlite:///./threat_drishti.db")
        assert resolved.database is not None
        path = Path(resolved.database)
        assert path.is_absolute()
        assert path.name == "threat_drishti.db"
        assert (path.parent / "pyproject.toml").exists()

    def test_in_memory_url_is_left_alone(self) -> None:
        assert resolve_database_url("sqlite://").database in (None, "")


def test_raw_sqlite3_connection_sees_the_same_protection(engine: Engine, row_id: int) -> None:
    """The guard lives in the database file itself, so any client of that file is bound by it."""
    db_file = engine.url.database
    assert db_file is not None
    connection = sqlite3.connect(db_file)
    try:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            connection.execute("DELETE FROM audit_log")
    finally:
        connection.close()


def test_create_db_engine_for_new_file_is_usable(tmp_path: Path) -> None:
    eng = create_db_engine(f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}")
    init_db(eng)
    assert write_audit(eng, actor="system", action="hello") >= 1
    eng.dispose()

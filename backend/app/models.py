"""SQLModel table definitions. See docs/SPEC.md section 4.

Deliberately no ``from __future__ import annotations``: SQLModel resolves column types from the
real annotation objects.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return uuid.uuid4().hex


# Status vocabularies (plain strings keep migrations trivial).
SESSION_ACTIVE = "active"
SESSION_CLOSED = "closed"
FINDING_PENDING = "pending"
FINDING_APPROVED = "approved"
FINDING_REJECTED = "rejected"

DEFAULT_PROJECT_ID = "default"


class Project(SQLModel, table=True):
    __tablename__ = "project"

    id: str = Field(default_factory=new_id, primary_key=True, max_length=64)
    name: str = Field(max_length=200)
    allowed_domains: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    allowed_cidrs: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utcnow)


class AuditSession(SQLModel, table=True):
    __tablename__ = "audit_session"

    id: str = Field(default_factory=new_id, primary_key=True, max_length=64)
    project_id: str = Field(foreign_key="project.id", index=True)
    status: str = Field(default=SESSION_ACTIVE, max_length=16)
    created_at: datetime = Field(default_factory=utcnow)
    ended_at: datetime | None = Field(default=None)


class Finding(SQLModel, table=True):
    __tablename__ = "finding"

    id: str = Field(default_factory=new_id, primary_key=True, max_length=64)
    session_id: str = Field(foreign_key="audit_session.id", index=True)
    project_id: str = Field(foreign_key="project.id", index=True)
    title: str = Field(max_length=300)
    description: str = Field(default="")
    technology: str | None = Field(default=None, max_length=200)
    version: str | None = Field(default=None, max_length=100)
    cve_id: str | None = Field(default=None, max_length=32, index=True)
    severity: str = Field(default="unknown", max_length=16)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    confidence_breakdown: dict[str, Any] = Field(
        default_factory=dict, sa_column=Column(JSON, nullable=False)
    )
    evidence: list[Any] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    status: str = Field(default=FINDING_PENDING, max_length=16, index=True)
    created_at: datetime = Field(default_factory=utcnow)
    reviewed_at: datetime | None = Field(default=None)
    reviewer_note: str | None = Field(default=None)


class AuditLog(SQLModel, table=True):
    """Append-only. SQLite triggers (see db.py) abort UPDATE and DELETE.

    ``project_id`` / ``session_id`` are intentionally NOT foreign keys: the log must never depend
    on, or be affected by, changes to other tables.
    """

    __tablename__ = "audit_log"
    __table_args__ = {"sqlite_autoincrement": True}

    id: int | None = Field(default=None, primary_key=True)
    timestamp: datetime = Field(default_factory=utcnow, index=True)
    project_id: str | None = Field(default=None, index=True, max_length=64)
    session_id: str | None = Field(default=None, index=True, max_length=64)
    actor: str = Field(max_length=16)
    action: str = Field(max_length=64, index=True)
    detail: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))

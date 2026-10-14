"""SQLModel table definitions. See docs/SPEC.md section 4.

Deliberately no ``from __future__ import annotations``: SQLModel resolves column types from the
real annotation objects.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Column, Index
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


# --------------------------------------------------------------------------- local NVD mirror
#
# Filled by `python -m app.nvd sync` / `load-snapshot` (Phase 2) and read by the CPE matcher.
# These tables are the only CVE authority (docs/SPEC.md sections 1.2 and 5).


class Cve(SQLModel, table=True):
    """One NVD CVE record. ``id`` is the CVE id, e.g. ``CVE-2021-44228``."""

    __tablename__ = "cve"

    id: str = Field(primary_key=True, max_length=32)
    description: str = Field(default="")
    published: datetime | None = Field(default=None)
    last_modified: datetime | None = Field(default=None)
    vuln_status: str | None = Field(default=None, max_length=32, index=True)
    cvss_v3_score: float | None = Field(default=None)
    cvss_v3_severity: str | None = Field(default=None, max_length=16)
    cvss_v3_vector: str | None = Field(default=None, max_length=128)
    references_json: list[Any] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    ingested_at: datetime = Field(default_factory=utcnow)


class CpeMatch(SQLModel, table=True):
    """One ``cpeMatch`` entry of a CVE's applicability configuration.

    ``config_index`` / ``node_index`` and the operators preserve the configuration tree so the
    matcher can evaluate AND ("running on") configurations. ``vendor`` / ``product`` / ``version``
    are parsed from ``criteria`` (unescaped, as written in the CPE; ``*`` any, ``-`` n/a).
    """

    __tablename__ = "cpe_match"
    __table_args__ = (Index("ix_cpe_match_vendor_product", "vendor", "product"),)

    id: int | None = Field(default=None, primary_key=True)
    cve_id: str = Field(foreign_key="cve.id", index=True, max_length=32)
    config_index: int = Field(default=0)
    node_index: int = Field(default=0)
    config_operator: str | None = Field(default=None, max_length=8)
    node_operator: str = Field(default="OR", max_length=8)
    node_negate: bool = Field(default=False)
    match_criteria_id: str | None = Field(default=None, max_length=64)
    criteria: str = Field(max_length=512)
    vendor: str = Field(max_length=128)
    product: str = Field(max_length=128)
    version: str = Field(default="*", max_length=128)
    version_start_including: str | None = Field(default=None, max_length=128)
    version_start_excluding: str | None = Field(default=None, max_length=128)
    version_end_including: str | None = Field(default=None, max_length=128)
    version_end_excluding: str | None = Field(default=None, max_length=128)
    vulnerable: bool = Field(default=True)


class NvdSyncState(SQLModel, table=True):
    """When each (vendor, product) was last loaded, and from where. Feeds ``nvd_data_as_of``."""

    __tablename__ = "nvd_sync_state"

    vendor: str = Field(primary_key=True, max_length=128)
    product: str = Field(primary_key=True, max_length=128)
    synced_at: datetime = Field(default_factory=utcnow)
    source: str = Field(default="api", max_length=16)  # "api" | "snapshot"
    cve_count: int = Field(default=0)
    match_count: int = Field(default=0)


# --------------------------------------------------------------------------- risk context (Item 2)
#
# CISA KEV and FIRST EPSS, loaded by `python -m app.nvd sync-risk`. They are read ONLY after the
# gate to explain and order findings; no verdict, filter or tool reads them (a test enforces it).


class Kev(SQLModel, table=True):
    """One entry of the CISA Known Exploited Vulnerabilities catalog."""

    __tablename__ = "kev"

    cve_id: str = Field(primary_key=True, max_length=32)
    vendor: str = Field(default="", max_length=200)
    product: str = Field(default="", max_length=200)
    name: str = Field(default="", max_length=500)
    date_added: str | None = Field(default=None, max_length=16)
    due_date: str | None = Field(default=None, max_length=16)
    known_ransomware_use: str = Field(default="Unknown", max_length=16)
    notes: str = Field(default="")


class Epss(SQLModel, table=True):
    """The EPSS probability estimate for one CVE on one day."""

    __tablename__ = "epss"

    cve_id: str = Field(primary_key=True, max_length=32)
    score: float
    percentile: float
    score_date: str = Field(default="", max_length=16)


class RiskSyncState(SQLModel, table=True):
    """When each risk source was loaded and the date its own data is as of."""

    __tablename__ = "risk_sync_state"

    source: str = Field(primary_key=True, max_length=8)  # "kev" | "epss"
    synced_at: datetime = Field(default_factory=utcnow)
    as_of: str | None = Field(default=None, max_length=32)  # catalog release / score date
    row_count: int = Field(default=0)
    origin: str = Field(default="api", max_length=16)  # "api" | "snapshot"


class DeviceToken(SQLModel, table=True):
    """A credential handed to the extension after a one-time pairing code was redeemed.

    Only the SHA-256 hash is stored; the token itself exists once, in the extension.
    """

    __tablename__ = "device_token"

    token_hash: str = Field(primary_key=True, max_length=64)
    label: str = Field(default="extension", max_length=40)
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime

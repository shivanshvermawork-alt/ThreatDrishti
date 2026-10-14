"""Findings and review decisions in the database. Nothing here touches a target.

A review decision only changes the ``Finding`` row and writes an audit entry. There is no code path
from a decision to any outbound action (SPEC section 1.1: the human decides; the system does not
act on targets).
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import Engine
from sqlmodel import Session, select

from app.db import write_audit
from app.models import (
    FINDING_APPROVED,
    FINDING_PENDING,
    FINDING_REJECTED,
    Finding,
    Project,
    utcnow,
)
from app.scope import ScopeConfig


class ReviewError(Exception):
    """A review decision could not be applied. ``code`` is machine readable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def ensure_project(engine: Engine, project_id: str, name: str, scope: ScopeConfig) -> Project:
    """Create the project (with its scope) if it does not exist; return it."""
    with Session(engine) as session:
        project = session.get(Project, project_id)
        if project is None:
            project = Project(
                id=project_id,
                name=name,
                allowed_domains=scope.allowed_domains,
                allowed_cidrs=scope.allowed_cidrs,
            )
            session.add(project)
            session.commit()
            session.refresh(project)
        return project


def create_finding(engine: Engine, **fields: Any) -> Finding:
    finding = Finding(**fields)
    with Session(engine) as session:
        session.add(finding)
        session.commit()
        session.refresh(finding)
    return finding


def get_finding(engine: Engine, finding_id: str) -> Finding | None:
    with Session(engine) as session:
        return session.get(Finding, finding_id)


def list_findings(engine: Engine, session_id: str) -> list[Finding]:
    with Session(engine) as session:
        return list(
            session.exec(
                select(Finding)
                .where(Finding.session_id == session_id)
                .order_by(Finding.confidence.desc(), Finding.created_at)  # type: ignore[attr-defined]
            ).all()
        )


def decide_finding(
    engine: Engine,
    *,
    project_id: str,
    session_id: str | None,
    finding_id: str,
    decision: str,
    note: str | None,
) -> Finding:
    """Approve or reject a pending finding of this project. Raises ``ReviewError``."""
    if decision not in ("approve", "reject"):
        raise ReviewError("invalid_decision", "decision must be 'approve' or 'reject'")
    with Session(engine) as session:
        finding = session.get(Finding, finding_id)
        if finding is None or finding.project_id != project_id:
            raise ReviewError("unknown_finding", "no such finding in this project")
        if finding.status != FINDING_PENDING:
            raise ReviewError("already_reviewed", f"finding is already {finding.status}")
        finding.status = FINDING_APPROVED if decision == "approve" else FINDING_REJECTED
        finding.reviewed_at = utcnow()
        finding.reviewer_note = note
        session.add(finding)
        session.commit()
        session.refresh(finding)
    write_audit(
        engine,
        actor="human",
        action="review_decision",
        detail={
            "finding_id": finding_id,
            "decision": decision,
            "cve_id": finding.cve_id,
            "note_length": len(note or ""),
        },
        project_id=project_id,
        session_id=session_id,
    )
    return finding

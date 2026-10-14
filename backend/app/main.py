"""FastAPI application: health, session issuing, project/scope management, WebSocket stream."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import text
from sqlmodel import Session, select

from app import PROTOCOL_VERSION, __version__
from app.agent.loop import review_card
from app.auth import (
    Principal,
    ensure_project_access,
    require_api_token,
    require_auth,
    resolve_api_token,
)
from app.config import REPO_ROOT, Settings, get_settings
from app.db import (
    create_audit_session,
    create_db_engine,
    get_project,
    init_db,
    run_db,
    seed_default_project,
    write_audit,
)
from app.export import approved_findings, build_export, render_markdown
from app.models import Finding, Project
from app.schemas import (
    HealthResponse,
    ProjectCreate,
    ProjectRead,
    SessionRequest,
    SessionResponse,
)
from app.scope import ScopeConfig
from app.security import create_session_token
from app.tools.registry import get_registry
from app.ws import router as ws_router

logger = logging.getLogger("threatdrishti")


def _project_to_read(project: Project) -> ProjectRead:
    return ProjectRead(
        id=project.id,
        name=project.name,
        scope=ScopeConfig(
            allowed_domains=project.allowed_domains, allowed_cidrs=project.allowed_cidrs
        ),
        created_at=project.created_at,
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = create_db_engine(settings.database_url)
        init_db(engine)
        seed_default_project(engine)
        app.state.engine = engine
        app.state.api_token = resolve_api_token(settings)
        get_registry()  # build + freeze the tool whitelist now, so a failure is a start-up failure
        if settings.jwt_secret_is_ephemeral:
            logger.warning(
                "JWT_SECRET is empty: using a random per-process secret. Set JWT_SECRET in .env "
                "so sessions survive restarts."
            )
        logger.info(
            "ThreatDrishtiAI %s ready (llm_provider=%s)", __version__, settings.llm_provider
        )
        try:
            yield
        finally:
            engine.dispose()

    # The interactive docs would document (and tempt people to expose) the API: off.
    app = FastAPI(
        title="ThreatDrishtiAI",
        version=__version__,
        description="Passive, read-only, human-approved web threat reconnaissance.",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.active_sessions = set()
    app.state.api_token = ""  # replaced in lifespan; empty never matches a bearer token

    # CORS: only the browser extension's origin. Web pages (even on localhost) get no CORS headers.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST", "PUT"],
        allow_headers=["Content-Type", "Authorization"],
        allow_credentials=False,
    )
    app.include_router(ws_router)
    # Every REST route except /health hangs off one of these two routers (tests enforce it).
    token_router = APIRouter(dependencies=[Depends(require_api_token)])
    auth_router = APIRouter(dependencies=[Depends(require_auth)])

    # ------------------------------------------------------------------ REST

    @app.get("/health", response_model=HealthResponse)
    async def health(request: Request) -> HealthResponse:
        def ping() -> bool:
            with Session(request.app.state.engine) as session:
                session.exec(text("SELECT 1"))  # type: ignore[call-overload]
            return True

        try:
            database_ok = await run_db(ping)
        except Exception:
            logger.exception("health check: database error")
            database_ok = False
        return HealthResponse(
            status="ok" if database_ok else "degraded",
            version=__version__,
            protocol_version=PROTOCOL_VERSION,
            database="ok" if database_ok else "error",
            llm_provider=settings.llm_provider,
            jwt_secret_ephemeral=settings.jwt_secret_is_ephemeral,
        )

    @token_router.post("/api/session", response_model=SessionResponse)
    async def create_session(body: SessionRequest, request: Request) -> SessionResponse:
        engine = request.app.state.engine
        project = await run_db(get_project, engine, body.project_id)
        if project is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown project_id")
        audit_session = await run_db(create_audit_session, engine, project.id)
        token, expires_at = create_session_token(
            project.id,
            audit_session.id,
            settings.jwt_secret.get_secret_value(),
            settings.session_ttl_seconds,
        )
        await run_db(
            write_audit,
            engine,
            actor="system",
            action="session_issued",
            detail={"expires_at": expires_at.isoformat()},
            project_id=project.id,
            session_id=audit_session.id,
        )
        return SessionResponse(
            token=token,
            session_id=audit_session.id,
            project_id=project.id,
            expires_at=expires_at,
            ttl_seconds=settings.session_ttl_seconds,
        )

    @token_router.post(
        "/api/projects", response_model=ProjectRead, status_code=status.HTTP_201_CREATED
    )
    async def create_project(body: ProjectCreate, request: Request) -> ProjectRead:
        engine = request.app.state.engine

        def insert() -> Project:
            project = Project(
                name=body.name,
                allowed_domains=body.scope.allowed_domains,
                allowed_cidrs=body.scope.allowed_cidrs,
            )
            with Session(engine) as session:
                session.add(project)
                session.commit()
                session.refresh(project)
            return project

        project = await run_db(insert)
        await run_db(
            write_audit,
            engine,
            actor="human",
            action="project_created",
            detail={"name": project.name, "scope": body.scope.model_dump()},
            project_id=project.id,
        )
        return _project_to_read(project)

    @auth_router.get("/api/projects/{project_id}", response_model=ProjectRead)
    async def read_project(
        project_id: str, request: Request, principal: Annotated[Principal, Depends(require_auth)]
    ) -> ProjectRead:
        ensure_project_access(principal, project_id)
        project = await run_db(get_project, request.app.state.engine, project_id)
        if project is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown project_id")
        return _project_to_read(project)

    @auth_router.put("/api/projects/{project_id}/scope", response_model=ProjectRead)
    async def update_scope(
        project_id: str,
        body: ScopeConfig,
        request: Request,
        principal: Annotated[Principal, Depends(require_auth)],
    ) -> ProjectRead:
        ensure_project_access(principal, project_id)
        engine = request.app.state.engine

        def update() -> Project | None:
            with Session(engine) as session:
                project = session.get(Project, project_id)
                if project is None:
                    return None
                project.allowed_domains = body.allowed_domains
                project.allowed_cidrs = body.allowed_cidrs
                session.add(project)
                session.commit()
                session.refresh(project)
                return project

        project = await run_db(update)
        if project is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown project_id")
        await run_db(
            write_audit,
            engine,
            actor="human",
            action="scope_updated",
            detail={"scope": body.model_dump()},
            project_id=project_id,
        )
        return _project_to_read(project)

    @auth_router.get("/api/comparison")
    async def latest_comparison() -> dict[str, Any]:
        """The latest committed grounded-vs-unguarded comparison (from the benchmark runner)."""
        path = REPO_ROOT / "evaluation" / "results" / "comparison-latest.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"status": "not available"}
        return data if isinstance(data, dict) else {"status": "not available"}

    @auth_router.get("/api/projects/{project_id}/findings")
    async def list_project_findings(
        project_id: str,
        request: Request,
        principal: Annotated[Principal, Depends(require_auth)],
        finding_status: str | None = Query(default=None, alias="status", max_length=16),
    ) -> dict[str, Any]:
        """Review cards of a project (any status), so a reopened panel can show them again."""
        ensure_project_access(principal, project_id)
        engine = request.app.state.engine
        if await run_db(get_project, engine, project_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown project_id")

        def load() -> list[Finding]:
            with Session(engine) as session:
                statement = select(Finding).where(Finding.project_id == project_id)
                if finding_status:
                    statement = statement.where(Finding.status == finding_status)
                return list(session.exec(statement.order_by(Finding.created_at)).all())  # type: ignore[arg-type]

        findings = await run_db(load)
        return {"findings": [review_card(f) for f in findings]}

    @auth_router.get("/api/projects/{project_id}/export")
    async def export_findings(
        project_id: str,
        request: Request,
        principal: Annotated[Principal, Depends(require_auth)],
        export_format: str = Query(default="json", alias="format", pattern="^(json|markdown)$"),
        session_id: str | None = Query(default=None, max_length=64),
    ) -> Any:
        """Approved findings only, as a JSON or Markdown advisory document."""
        ensure_project_access(principal, project_id)
        engine = request.app.state.engine
        project = await run_db(get_project, engine, project_id)
        if project is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown project_id")
        findings = await run_db(approved_findings, engine, project_id, session_id)
        document = build_export(project, findings, reporter=settings.reporter_name)
        await run_db(
            write_audit,
            engine,
            actor="human",
            action="advisory_exported",
            detail={
                "format": export_format,
                "advisories": document["advisory_count"],
                "session_id": session_id,
            },
            project_id=project_id,
        )
        stem = f"threatdrishti-advisories-{project_id}"
        if export_format == "markdown":
            return PlainTextResponse(
                render_markdown(document),
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{stem}.md"'},
            )
        return JSONResponse(
            document, headers={"Content-Disposition": f'attachment; filename="{stem}.json"'}
        )

    app.include_router(token_router)
    app.include_router(auth_router)
    return app


app = create_app()

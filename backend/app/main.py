"""FastAPI application: health, session issuing, project/scope management, WebSocket stream."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlmodel import Session

from app import PROTOCOL_VERSION, __version__
from app.config import LOCALHOST_ORIGIN_REGEX, Settings, get_settings
from app.db import (
    create_audit_session,
    create_db_engine,
    get_project,
    init_db,
    run_db,
    seed_default_project,
    write_audit,
)
from app.models import Project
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

    app = FastAPI(
        title="ThreatDrishtiAI",
        version=__version__,
        description="Passive, read-only, human-approved web threat reconnaissance.",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.active_sessions = set()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_origin_regex=LOCALHOST_ORIGIN_REGEX,
        allow_methods=["GET", "POST", "PUT"],
        allow_headers=["Content-Type", "Authorization"],
        allow_credentials=False,
    )
    app.include_router(ws_router)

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

    @app.post("/api/session", response_model=SessionResponse)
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

    @app.post("/api/projects", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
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

    @app.get("/api/projects/{project_id}", response_model=ProjectRead)
    async def read_project(project_id: str, request: Request) -> ProjectRead:
        project = await run_db(get_project, request.app.state.engine, project_id)
        if project is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown project_id")
        return _project_to_read(project)

    @app.put("/api/projects/{project_id}/scope", response_model=ProjectRead)
    async def update_scope(project_id: str, body: ScopeConfig, request: Request) -> ProjectRead:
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

    return app


app = create_app()

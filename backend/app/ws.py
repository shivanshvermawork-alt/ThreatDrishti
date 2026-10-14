"""WebSocket endpoint /ws/react-stream: hello, heartbeat, telemetry, agent stream, review decisions.

In-scope telemetry starts the agent (when ``AGENT_ENABLED``); its thoughts, tool calls, tool results
and review cards are streamed back with the same envelope and per-sender ``seq`` numbers. A
``review_decision`` only updates the finding and the audit log; it never acts on a target.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from typing import Any

import anyio
from fastapi import APIRouter, WebSocket
from pydantic import BaseModel, ValidationError
from starlette.websockets import WebSocketDisconnect, WebSocketState

from app import PROTOCOL_VERSION, __version__
from app.agent.llm.base import LLMError
from app.agent.llm.factory import make_provider
from app.agent.loop import AgentLoop, review_card
from app.agent.store import ReviewError, decide_finding
from app.config import Settings
from app.db import (
    close_audit_session,
    get_audit_session,
    get_project,
    run_db,
    write_audit,
)
from app.models import SESSION_ACTIVE
from app.schemas import (
    CLIENT_MESSAGE_TYPES,
    Envelope,
    ErrorCode,
    ErrorPayload,
    HaltPayload,
    HeartbeatPayload,
    HelloAckPayload,
    HelloPayload,
    MessageType,
    ReviewDecisionPayload,
    TelemetryAckPayload,
    TelemetryPayload,
)
from app.scope import ScopeConfig, ScopeValidator
from app.security import (
    TokenClaims,
    TokenError,
    sanitize_telemetry,
    verify_token,
)
from app.tools.registry import get_registry

logger = logging.getLogger("threatdrishti.ws")
router = APIRouter()

SUBPROTOCOL = "threatdrishti.v1"
BEARER_PREFIX = "bearer."

# Close codes (docs/SPEC.md section 3.1)
CLOSE_AUTH = 4401
CLOSE_ORIGIN = 4403
CLOSE_IDLE = 4408
CLOSE_DUPLICATE = 4409
CLOSE_TOO_LARGE = 1009
CLOSE_INTERNAL = 1011
CLOSE_NORMAL = 1000


def _extract_token(websocket: WebSocket) -> str | None:
    """Token from the subprotocol list (browsers) or an Authorization header (other clients)."""
    for offered in websocket.scope.get("subprotocols", []):
        if offered.startswith(BEARER_PREFIX):
            return offered[len(BEARER_PREFIX) :]
    header = websocket.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


def _validation_details(exc: ValidationError) -> list[dict[str, Any]]:
    """Field locations and reasons only; never echo the offending input back."""
    return [
        {"loc": [str(part) for part in err["loc"]], "msg": err["msg"], "type": err["type"]}
        for err in exc.errors(include_input=False, include_url=False, include_context=False)
    ]


class StreamConnection:
    """State and behaviour of one authenticated WebSocket connection."""

    def __init__(self, websocket: WebSocket, claims: TokenClaims, settings: Settings) -> None:
        self.ws = websocket
        self.claims = claims
        self.settings = settings
        self.engine = websocket.app.state.engine
        self.seq_out = 0
        self.last_seq_in = 0
        self.greeted = False
        self.halted = False
        self.agent_task: asyncio.Task[None] | None = None
        self._send_lock = asyncio.Lock()

    # ------------------------------------------------------------------ sending

    async def send(self, type_: MessageType, payload: BaseModel | dict[str, Any]) -> None:
        body = payload.model_dump(mode="json") if isinstance(payload, BaseModel) else payload
        # One lock around "number it, then send it": the agent task and the receive loop both send,
        # and seq numbers must reach the client in order.
        async with self._send_lock:
            self.seq_out += 1
            envelope = {
                "type": type_.value,
                "session_id": self.claims.session_id,
                "seq": self.seq_out,
                "timestamp": datetime.now(UTC)
                .isoformat(timespec="milliseconds")
                .replace("+00:00", "Z"),
                "payload": body,
            }
            await self.ws.send_text(json.dumps(envelope))

    async def send_error(
        self,
        code: ErrorCode,
        message: str,
        *,
        ref_seq: int | None = None,
        details: list[dict[str, Any]] | None = None,
    ) -> None:
        await self.send(
            MessageType.ERROR,
            ErrorPayload(code=code, message=message, ref_seq=ref_seq, details=details),
        )
        # Record that something went wrong, but never the content that caused it.
        await self.audit("system", "protocol_error", {"code": code.value, "ref_seq": ref_seq})

    async def audit(self, actor: str, action: str, detail: dict[str, Any] | None = None) -> int:
        return await run_db(
            write_audit,
            self.engine,
            actor=actor,
            action=action,
            detail=detail,
            project_id=self.claims.project_id,
            session_id=self.claims.session_id,
        )

    async def close(self, code: int) -> None:
        if self.ws.application_state == WebSocketState.CONNECTED:
            await self.ws.close(code=code)

    # ------------------------------------------------------------------ main loop

    async def run(self) -> None:
        await self.audit("system", "ws_connected", {})
        while True:
            try:
                message = await asyncio.wait_for(
                    self.ws.receive(), timeout=self.settings.ws_idle_timeout_seconds
                )
            except TimeoutError:
                await self.send_error(ErrorCode.IDLE_TIMEOUT, "closing idle connection")
                await self.close(CLOSE_IDLE)
                return
            if message["type"] == "websocket.disconnect":
                return

            raw = message.get("text")
            if raw is None:
                await self.send_error(ErrorCode.INVALID_JSON, "only text frames are supported")
                continue
            if len(raw.encode("utf-8")) > self.settings.ws_max_message_bytes:
                await self.send_error(
                    ErrorCode.MESSAGE_TOO_LARGE,
                    f"message exceeds {self.settings.ws_max_message_bytes} bytes",
                )
                await self.close(CLOSE_TOO_LARGE)
                return

            if datetime.now(UTC) >= self.claims.expires_at:
                await self.send_error(ErrorCode.TOKEN_EXPIRED, "session token expired; reconnect")
                await self.close(CLOSE_AUTH)
                return

            await self.handle_raw(raw)

    async def handle_raw(self, raw: str) -> None:
        try:
            data = json.loads(raw)
        except ValueError:
            await self.send_error(ErrorCode.INVALID_JSON, "message is not valid JSON")
            return
        if not isinstance(data, dict):
            await self.send_error(ErrorCode.INVALID_ENVELOPE, "message must be a JSON object")
            return
        raw_seq = data.get("seq")
        ref_seq = raw_seq if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) else None

        try:
            envelope = Envelope.model_validate(data)
        except ValidationError as exc:
            await self.send_error(
                ErrorCode.INVALID_ENVELOPE,
                "envelope failed validation",
                ref_seq=ref_seq,
                details=_validation_details(exc),
            )
            return

        if envelope.session_id != self.claims.session_id:
            await self.send_error(
                ErrorCode.SESSION_MISMATCH,
                "session_id does not match the authenticated session",
                ref_seq=envelope.seq,
            )
            return
        if envelope.seq <= self.last_seq_in:
            await self.send_error(
                ErrorCode.BAD_SEQUENCE,
                f"seq must be greater than the last accepted seq ({self.last_seq_in})",
                ref_seq=envelope.seq,
            )
            return
        self.last_seq_in = envelope.seq

        if envelope.type not in CLIENT_MESSAGE_TYPES:
            await self.send_error(
                ErrorCode.INVALID_DIRECTION,
                f"clients may not send {envelope.type.value!r} messages",
                ref_seq=envelope.seq,
            )
            return
        if (
            envelope.type is not MessageType.HEARTBEAT
            and not self.greeted
            and (envelope.type is not MessageType.HELLO)
        ):
            await self.send_error(
                ErrorCode.HELLO_REQUIRED,
                "send a hello message before anything else",
                ref_seq=envelope.seq,
            )
            return

        try:
            match envelope.type:
                case MessageType.HELLO:
                    await self.on_hello(envelope)
                case MessageType.HEARTBEAT:
                    await self.on_heartbeat(envelope)
                case MessageType.TELEMETRY:
                    await self.on_telemetry(envelope)
                case MessageType.REVIEW_DECISION:
                    await self.on_review_decision(envelope)
                case MessageType.HALT:
                    await self.on_halt(envelope)
        except ValidationError as exc:
            await self.send_error(
                ErrorCode.INVALID_PAYLOAD,
                f"{envelope.type.value} payload failed validation",
                ref_seq=envelope.seq,
                details=_validation_details(exc),
            )

    # ------------------------------------------------------------------ handlers

    async def on_hello(self, envelope: Envelope) -> None:
        hello = HelloPayload.model_validate(envelope.payload)
        if self.greeted:
            await self.send_error(
                ErrorCode.DUPLICATE_HELLO, "hello was already acknowledged", ref_seq=envelope.seq
            )
            return
        if hello.protocol_version != PROTOCOL_VERSION:
            await self.send_error(
                ErrorCode.UNSUPPORTED_PROTOCOL,
                f"server speaks protocol {PROTOCOL_VERSION}, client sent {hello.protocol_version}",
                ref_seq=envelope.seq,
            )
            return
        self.greeted = True
        await self.audit(
            "extension",
            "hello",
            {"client": hello.client, "client_version": hello.client_version},
        )
        await self.send(
            MessageType.HELLO_ACK,
            HelloAckPayload(
                server_version=__version__,
                protocol_version=PROTOCOL_VERSION,
                session_id=self.claims.session_id,
                project_id=self.claims.project_id,
                heartbeat_interval_s=self.settings.heartbeat_interval_seconds,
                idle_timeout_s=self.settings.ws_idle_timeout_seconds,
                server_time=datetime.now(UTC),
                tools=list(get_registry().whitelist),
            ),
        )

    async def on_heartbeat(self, envelope: Envelope) -> None:
        HeartbeatPayload.model_validate(envelope.payload)
        await self.send(MessageType.HEARTBEAT, {"server_time": datetime.now(UTC).isoformat()})

    async def on_telemetry(self, envelope: Envelope) -> None:
        telemetry = TelemetryPayload.model_validate(envelope.payload)
        if self.halted:
            await self.send_error(
                ErrorCode.HALTED,
                "the kill switch was pressed; telemetry is ignored",
                ref_seq=envelope.seq,
            )
            return

        project = await run_db(get_project, self.engine, self.claims.project_id)
        if project is None:
            await self.send_error(
                ErrorCode.INTERNAL_ERROR, "project no longer exists", ref_seq=envelope.seq
            )
            await self.close(CLOSE_INTERNAL)
            return
        scope = ScopeValidator(
            ScopeConfig(
                allowed_domains=project.allowed_domains, allowed_cidrs=project.allowed_cidrs
            )
        )
        decision = scope.check(telemetry.url)
        if not decision.allowed:
            await self.audit(
                "extension",
                "telemetry_rejected",
                {"reason": decision.reason, "host": decision.host, "ref_seq": envelope.seq},
            )
            await self.send_error(
                ErrorCode.OUT_OF_SCOPE,
                f"telemetry rejected: {decision.reason}",
                ref_seq=envelope.seq,
            )
            return

        audit_id = await self.audit(
            "extension",
            "telemetry_received",
            {
                "ref_seq": envelope.seq,
                "scope_rule": decision.matched_rule,
                "telemetry": sanitize_telemetry(telemetry.model_dump(mode="json")),
            },
        )
        await self.send(
            MessageType.TELEMETRY_ACK,
            TelemetryAckPayload(ref_seq=envelope.seq, audit_id=audit_id),
        )
        await self.maybe_start_agent(telemetry, scope, envelope.seq)

    async def maybe_start_agent(
        self, telemetry: TelemetryPayload, scope: ScopeValidator, ref_seq: int
    ) -> None:
        """Start one agent run for this telemetry, unless disabled or one is already running."""
        if not self.settings.agent_enabled:
            return
        if self.agent_task is not None and not self.agent_task.done():
            await self.audit("system", "agent_skipped_busy", {"ref_seq": ref_seq})
            return
        self.agent_task = asyncio.create_task(self.run_agent(telemetry, scope))

    async def run_agent(self, telemetry: TelemetryPayload, scope: ScopeValidator) -> None:
        try:
            provider = make_provider(self.settings)
        except (ValueError, LLMError) as exc:
            await self.audit("agent", "agent_not_started", {"reason": str(exc)[:200]})
            return
        loop = AgentLoop(
            engine=self.engine,
            settings=self.settings,
            provider=provider,
            scope=scope,
            telemetry=telemetry.model_dump(mode="json"),
            project_id=self.claims.project_id,
            session_id=self.claims.session_id,
            emit=self.send,
            target=self.settings.recon_fixture_target,
            recon_mode=self.settings.recon_mode,
        )
        try:
            await loop.run()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("agent run failed for session %s", self.claims.session_id)
            await self.audit("agent", "agent_error", {"error": "internal error"})

    def cancel_agent(self) -> None:
        if self.agent_task is not None and not self.agent_task.done():
            self.agent_task.cancel()

    async def on_halt(self, envelope: Envelope) -> None:
        """Kill switch: stop the running agent, record it, acknowledge, and close the connection."""
        halt = HaltPayload.model_validate(envelope.payload)
        self.halted = True
        was_running = self.agent_task is not None and not self.agent_task.done()
        task = self.agent_task
        self.cancel_agent()
        if task is not None and was_running:
            # Let the loop write its own ``agent_cancelled`` audit row before we answer.
            await asyncio.wait([task], timeout=5)
        await self.audit(
            "human",
            "halted",
            {"reason": (halt.reason or "")[:200], "agent_was_running": was_running},
        )
        await self.send(MessageType.HALT_ACK, {"agent_cancelled": was_running})
        await self.close(CLOSE_NORMAL)

    async def on_review_decision(self, envelope: Envelope) -> None:
        decision = ReviewDecisionPayload.model_validate(envelope.payload)
        try:
            finding = await run_db(
                decide_finding,
                self.engine,
                project_id=self.claims.project_id,
                session_id=self.claims.session_id,
                finding_id=decision.finding_id,
                decision=decision.decision,
                note=decision.note,
            )
        except ReviewError as exc:
            code = (
                ErrorCode.UNKNOWN_FINDING
                if exc.code == "unknown_finding"
                else ErrorCode.ALREADY_REVIEWED
            )
            await self.send_error(code, str(exc), ref_seq=envelope.seq)
            return
        # The updated card is the acknowledgement. Nothing is sent to, or done to, any target.
        await self.send(MessageType.REVIEW_CARD, review_card(finding))


@router.websocket("/ws/react-stream")
async def react_stream(websocket: WebSocket) -> None:
    state = websocket.app.state
    settings: Settings = state.settings

    # 1. Origin. Browsers always send it; non-browser clients may omit it.
    origin = websocket.headers.get("origin")
    if origin is not None and not settings.is_origin_allowed(origin):
        await websocket.close(code=CLOSE_ORIGIN)
        return

    # 2. Token.
    token = _extract_token(websocket)
    if not token:
        await websocket.close(code=CLOSE_AUTH)
        return
    try:
        claims = verify_token(token, settings.jwt_secret.get_secret_value())
    except TokenError:  # includes expired tokens
        await websocket.close(code=CLOSE_AUTH)
        return

    # 3. The session must exist, be active, and belong to the project named in the token.
    audit_session = await run_db(get_audit_session, state.engine, claims.session_id)
    if (
        audit_session is None
        or audit_session.status != SESSION_ACTIVE
        or audit_session.project_id != claims.project_id
    ):
        await websocket.close(code=CLOSE_AUTH)
        return

    # 4. One live connection per session.
    if claims.session_id in state.active_sessions:
        await websocket.close(code=CLOSE_DUPLICATE)
        return
    state.active_sessions.add(claims.session_id)

    connection = StreamConnection(websocket, claims, settings)
    try:
        offered = websocket.scope.get("subprotocols", [])
        await websocket.accept(subprotocol=SUBPROTOCOL if SUBPROTOCOL in offered else None)
        await connection.run()
    except WebSocketDisconnect:
        pass
    except Exception:
        logger.exception("unhandled error on websocket session %s", claims.session_id)
        try:
            await connection.send_error(ErrorCode.INTERNAL_ERROR, "internal server error")
            await connection.close(CLOSE_INTERNAL)
        except Exception:  # noqa: BLE001  # the socket may already be gone
            logger.debug("could not report internal error to client", exc_info=True)
    finally:
        connection.cancel_agent()
        state.active_sessions.discard(claims.session_id)
        # Shielded: cleanup and the audit record must survive the task being cancelled
        # (server shutdown, test client teardown).
        with anyio.CancelScope(shield=True):
            await run_db(close_audit_session, state.engine, claims.session_id)
            await run_db(
                write_audit,
                state.engine,
                actor="system",
                action="ws_disconnected",
                detail={},
                project_id=claims.project_id,
                session_id=claims.session_id,
            )

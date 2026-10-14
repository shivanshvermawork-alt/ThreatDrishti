"""Pydantic schemas: the WebSocket envelope + payloads (docs/SPEC.md section 3) and REST bodies."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StringConstraints,
)

from app.scope import ScopeConfig


class Strict(BaseModel):
    """Base for every inbound model: unknown fields are an error, not silently ignored."""

    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------- WebSocket


class MessageType(StrEnum):
    HELLO = "hello"
    HELLO_ACK = "hello_ack"
    TELEMETRY = "telemetry"
    TELEMETRY_ACK = "telemetry_ack"
    AGENT_THOUGHT = "agent_thought"
    AGENT_STATUS = "agent_status"
    ROUND_SUMMARY = "round_summary"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    REVIEW_CARD = "review_card"
    REVIEW_DECISION = "review_decision"
    HALT = "halt"
    HALT_ACK = "halt_ack"
    ERROR = "error"
    HEARTBEAT = "heartbeat"


# Which types each side may send. Anything else is an `invalid_direction` error.
CLIENT_MESSAGE_TYPES = frozenset(
    {
        MessageType.HELLO,
        MessageType.TELEMETRY,
        MessageType.REVIEW_DECISION,
        MessageType.HALT,
        MessageType.HEARTBEAT,
    }
)


class ErrorCode(StrEnum):
    INVALID_JSON = "invalid_json"
    INVALID_ENVELOPE = "invalid_envelope"
    INVALID_PAYLOAD = "invalid_payload"
    SESSION_MISMATCH = "session_mismatch"
    BAD_SEQUENCE = "bad_sequence"
    HELLO_REQUIRED = "hello_required"
    DUPLICATE_HELLO = "duplicate_hello"
    UNSUPPORTED_PROTOCOL = "unsupported_protocol"
    INVALID_DIRECTION = "invalid_direction"
    OUT_OF_SCOPE = "out_of_scope"
    MESSAGE_TOO_LARGE = "message_too_large"
    IDLE_TIMEOUT = "idle_timeout"
    TOKEN_EXPIRED = "token_expired"  # noqa: S105 - an error code, not a credential
    NOT_IMPLEMENTED = "not_implemented"
    UNKNOWN_FINDING = "unknown_finding"
    ALREADY_REVIEWED = "already_reviewed"
    HALTED = "halted"
    INTERNAL_ERROR = "internal_error"


class Envelope(Strict):
    type: MessageType
    session_id: Annotated[str, StringConstraints(min_length=1, max_length=128)]
    seq: Annotated[StrictInt, Field(ge=1, le=2**53)]
    timestamp: AwareDatetime
    payload: dict[str, Any]


ShortStr = Annotated[str, StringConstraints(min_length=1, max_length=200)]


class HelloPayload(Strict):
    client: ShortStr
    client_version: ShortStr
    protocol_version: StrictInt


class HelloAckPayload(BaseModel):
    server_version: str
    protocol_version: int
    session_id: str
    project_id: str
    heartbeat_interval_s: int
    idle_timeout_s: int
    server_time: datetime
    tools: list[str]


class TelemetryPayload(Strict):
    url: Annotated[str, StringConstraints(min_length=1, max_length=2048)]
    status_code: int | None = Field(default=None, ge=100, le=599)
    headers: dict[
        Annotated[str, StringConstraints(max_length=128)],
        Annotated[str, StringConstraints(max_length=4096)],
    ] = Field(default_factory=dict, max_length=100)
    script_urls: list[Annotated[str, StringConstraints(max_length=2048)]] = Field(
        default_factory=list, max_length=200
    )
    dom_markers: list[Annotated[str, StringConstraints(max_length=512)]] = Field(
        default_factory=list, max_length=200
    )
    cookie_names: list[Annotated[str, StringConstraints(max_length=128)]] = Field(
        default_factory=list, max_length=100
    )
    """Cookie NAMES only. Values are never sent (SPEC section 9.2)."""
    remote_ip: Annotated[str, StringConstraints(max_length=64)] | None = None
    """Server IP the browser connected to (webRequest ``ip``). The backend never resolves DNS."""
    captured_at: AwareDatetime | None = None


class TelemetryAckPayload(BaseModel):
    ref_seq: int
    audit_id: int


class ReviewDecisionPayload(Strict):
    finding_id: ShortStr
    decision: Literal["approve", "reject"]
    note: Annotated[str, StringConstraints(max_length=2000)] | None = None


class HaltPayload(Strict):
    """The kill switch. The extension sends it just before closing the socket."""

    reason: Annotated[str, StringConstraints(max_length=200)] | None = None


class ErrorPayload(BaseModel):
    code: ErrorCode
    message: str
    ref_seq: int | None = None
    details: list[dict[str, Any]] | None = None


class HeartbeatPayload(Strict):
    pass


# --------------------------------------------------------------------------- REST


class SessionRequest(Strict):
    project_id: Annotated[str, StringConstraints(min_length=1, max_length=64)]


class SessionResponse(BaseModel):
    token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - OAuth token type, not a credential
    session_id: str
    project_id: str
    expires_at: datetime
    ttl_seconds: int


class ProjectCreate(Strict):
    name: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    scope: ScopeConfig = Field(default_factory=ScopeConfig)


class ProjectRead(BaseModel):
    id: str
    name: str
    scope: ScopeConfig
    created_at: datetime


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    version: str
    protocol_version: int
    database: Literal["ok", "error"]
    llm_provider: str
    jwt_secret_ephemeral: bool

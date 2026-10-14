"""WebSocket protocol: auth, handshake, heartbeat, validation errors, scoped telemetry, audit."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from starlette.testclient import WebSocketTestSession
from starlette.websockets import WebSocketDisconnect

from app.security import create_session_token
from tests.conftest import EXTENSION_ORIGIN, TEST_JWT_SECRET

WS_URL = "/ws/react-stream"


def now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def envelope(
    type_: str, session_id: str, seq: int, payload: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "type": type_,
        "session_id": session_id,
        "seq": seq,
        "timestamp": now_iso(),
        "payload": payload or {},
    }


HELLO = {"client": "pytest", "client_version": "0.0.1", "protocol_version": 1}


def new_session(client: TestClient, project_id: str = "default") -> dict[str, Any]:
    response = client.post("/api/session", json={"project_id": project_id})
    assert response.status_code == 200, response.text
    return response.json()


@contextmanager
def open_ws(
    client: TestClient, session: dict[str, Any], **kwargs: Any
) -> Iterator[WebSocketTestSession]:
    subprotocols = ["threatdrishti.v1", f"bearer.{session['token']}"]
    with client.websocket_connect(WS_URL, subprotocols=subprotocols, **kwargs) as ws:
        yield ws


class Peer:
    """Tiny helper that keeps a client-side seq counter."""

    def __init__(self, ws: WebSocketTestSession, session_id: str) -> None:
        self.ws = ws
        self.session_id = session_id
        self.seq = 0

    def send(self, type_: str, payload: dict[str, Any] | None = None) -> None:
        self.seq += 1
        self.ws.send_text(json.dumps(envelope(type_, self.session_id, self.seq, payload)))

    def send_raw(self, raw: str) -> None:
        self.ws.send_text(raw)

    def recv(self) -> dict[str, Any]:
        return json.loads(self.ws.receive_text())

    def hello(self) -> dict[str, Any]:
        self.send("hello", HELLO)
        return self.recv()


@contextmanager
def connected(
    client: TestClient, project_id: str = "default", greeted: bool = True
) -> Iterator[Peer]:
    session = new_session(client, project_id)
    with open_ws(client, session) as ws:
        peer = Peer(ws, session["session_id"])
        if greeted:
            assert peer.hello()["type"] == "hello_ack"
        yield peer


def audit_actions(client: TestClient) -> list[str]:
    engine = client.app.state.engine  # type: ignore[attr-defined]
    with engine.connect() as conn:
        return [r[0] for r in conn.execute(text("SELECT action FROM audit_log ORDER BY id"))]


def wait_for_audit_action(client: TestClient, action: str, timeout: float = 5.0) -> list[str]:
    """Server-side cleanup (disconnect audit row) runs after the client side has exited."""
    deadline = time.monotonic() + timeout
    while True:
        actions = audit_actions(client)
        if action in actions or time.monotonic() > deadline:
            return actions
        time.sleep(0.02)


def audit_rows(client: TestClient, action: str) -> list[dict[str, Any]]:
    engine = client.app.state.engine  # type: ignore[attr-defined]
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT detail FROM audit_log WHERE action = :a ORDER BY id"), {"a": action}
        )
        return [json.loads(r[0]) for r in rows]


# --------------------------------------------------------------------------- authentication


class TestAuthentication:
    def test_missing_token_is_rejected(self, client: TestClient) -> None:
        with pytest.raises(WebSocketDisconnect) as info, client.websocket_connect(WS_URL):
            pass
        assert info.value.code == 4401

    def test_garbage_token_is_rejected(self, client: TestClient) -> None:
        with (
            pytest.raises(WebSocketDisconnect) as info,
            client.websocket_connect(WS_URL, subprotocols=["threatdrishti.v1", "bearer.not-a-jwt"]),
        ):
            pass
        assert info.value.code == 4401

    def test_token_signed_with_wrong_secret_is_rejected(self, client: TestClient) -> None:
        session = new_session(client)
        forged, _ = create_session_token("default", session["session_id"], "w" * 40, 600)
        with (
            pytest.raises(WebSocketDisconnect) as info,
            client.websocket_connect(WS_URL, subprotocols=["threatdrishti.v1", f"bearer.{forged}"]),
        ):
            pass
        assert info.value.code == 4401

    def test_expired_token_is_rejected(self, client: TestClient) -> None:
        session = new_session(client)
        old, _ = create_session_token(
            "default",
            session["session_id"],
            TEST_JWT_SECRET,
            60,
            now=datetime.now(UTC) - timedelta(hours=1),
        )
        with (
            pytest.raises(WebSocketDisconnect) as info,
            client.websocket_connect(WS_URL, subprotocols=["threatdrishti.v1", f"bearer.{old}"]),
        ):
            pass
        assert info.value.code == 4401

    def test_valid_token_for_a_session_that_does_not_exist_is_rejected(
        self, client: TestClient
    ) -> None:
        token, _ = create_session_token("default", "ghost-session", TEST_JWT_SECRET, 600)
        with (
            pytest.raises(WebSocketDisconnect) as info,
            client.websocket_connect(WS_URL, subprotocols=["threatdrishti.v1", f"bearer.{token}"]),
        ):
            pass
        assert info.value.code == 4401

    def test_token_for_the_wrong_project_is_rejected(self, client: TestClient) -> None:
        other = client.post("/api/projects", json={"name": "other"}).json()
        session = new_session(client, "default")
        mismatched, _ = create_session_token(
            other["id"], session["session_id"], TEST_JWT_SECRET, 600
        )
        with (
            pytest.raises(WebSocketDisconnect) as info,
            client.websocket_connect(
                WS_URL, subprotocols=["threatdrishti.v1", f"bearer.{mismatched}"]
            ),
        ):
            pass
        assert info.value.code == 4401

    def test_authorization_header_works_for_non_browser_clients(self, client: TestClient) -> None:
        session = new_session(client)
        with client.websocket_connect(
            WS_URL, headers={"Authorization": f"Bearer {session['token']}"}
        ) as ws:
            peer = Peer(ws, session["session_id"])
            assert peer.hello()["type"] == "hello_ack"

    def test_browser_origin_must_be_allowed(self, client: TestClient) -> None:
        session = new_session(client)
        with (
            pytest.raises(WebSocketDisconnect) as info,
            client.websocket_connect(
                WS_URL,
                subprotocols=["threatdrishti.v1", f"bearer.{session['token']}"],
                headers={"Origin": "https://evil.example"},
            ),
        ):
            pass
        assert info.value.code == 4403

    def test_extension_origin_is_accepted(self, client: TestClient) -> None:
        session = new_session(client)
        with open_ws(client, session, headers={"Origin": EXTENSION_ORIGIN}) as ws:
            assert Peer(ws, session["session_id"]).hello()["type"] == "hello_ack"

    def test_server_selects_the_plain_subprotocol_not_the_one_carrying_the_token(
        self, client: TestClient
    ) -> None:
        session = new_session(client)
        with open_ws(client, session) as ws:
            assert ws.accepted_subprotocol == "threatdrishti.v1"

    def test_a_session_allows_only_one_live_connection(self, client: TestClient) -> None:
        session = new_session(client)
        with open_ws(client, session) as first:
            assert Peer(first, session["session_id"]).hello()["type"] == "hello_ack"
            with pytest.raises(WebSocketDisconnect) as info, open_ws(client, session):
                pass
            assert info.value.code == 4409

    def test_a_closed_session_cannot_be_reused(self, client: TestClient) -> None:
        session = new_session(client)
        with open_ws(client, session) as ws:
            Peer(ws, session["session_id"]).hello()
        with pytest.raises(WebSocketDisconnect) as info, open_ws(client, session):
            pass
        assert info.value.code == 4401


# --------------------------------------------------------------------------- handshake / heartbeat


class TestHandshake:
    def test_hello_is_acknowledged_with_session_details_and_tool_whitelist(
        self, client: TestClient
    ) -> None:
        session = new_session(client)
        with open_ws(client, session) as ws:
            peer = Peer(ws, session["session_id"])
            ack = peer.hello()
        assert ack["type"] == "hello_ack"
        assert ack["session_id"] == session["session_id"]
        assert ack["seq"] == 1
        assert ack["timestamp"].endswith("Z")
        payload = ack["payload"]
        assert payload["project_id"] == "default"
        assert payload["protocol_version"] == 1
        assert payload["heartbeat_interval_s"] == 20
        assert sorted(payload["tools"]) == [
            "crt_sh_lookup", "exposure_lookup", "fingerprint_technologies", "nvd_cve_search",
        ]  # fmt: skip

    def test_server_sequence_numbers_increase(self, client: TestClient) -> None:
        with connected(client, greeted=False) as peer:
            assert peer.hello()["seq"] == 1
            peer.send("heartbeat")
            assert peer.recv()["seq"] == 2

    def test_heartbeat_is_answered_before_and_after_hello(self, client: TestClient) -> None:
        with connected(client, greeted=False) as peer:
            peer.send("heartbeat")
            reply = peer.recv()
            assert reply["type"] == "heartbeat"
            assert "server_time" in reply["payload"]
            peer.hello()
            peer.send("heartbeat")
            assert peer.recv()["type"] == "heartbeat"

    def test_telemetry_before_hello_is_refused(self, client: TestClient) -> None:
        with connected(client, greeted=False) as peer:
            peer.send("telemetry", {"url": "https://example.com"})
            error = peer.recv()
            assert error["type"] == "error"
            assert error["payload"]["code"] == "hello_required"

    def test_second_hello_is_refused(self, client: TestClient) -> None:
        with connected(client) as peer:
            peer.send("hello", HELLO)
            assert peer.recv()["payload"]["code"] == "duplicate_hello"

    def test_unsupported_protocol_version(self, client: TestClient) -> None:
        with connected(client, greeted=False) as peer:
            peer.send("hello", {**HELLO, "protocol_version": 99})
            error = peer.recv()
            assert error["payload"]["code"] == "unsupported_protocol"
            peer.send("hello", HELLO)  # the client may retry with a good one
            assert peer.recv()["type"] == "hello_ack"

    def test_disconnect_closes_the_session_and_is_audited(self, client: TestClient) -> None:
        session = new_session(client)
        with open_ws(client, session) as ws:
            Peer(ws, session["session_id"]).hello()
        actions = wait_for_audit_action(client, "ws_disconnected")
        assert actions.count("ws_connected") == 1
        assert actions[-1] == "ws_disconnected"
        engine = client.app.state.engine  # type: ignore[attr-defined]
        with engine.connect() as conn:
            status = conn.execute(
                text("SELECT status FROM audit_session WHERE id = :i"), {"i": session["session_id"]}
            ).scalar_one()
        assert status == "closed"


# --------------------------------------------------------------------------- invalid input


class TestInvalidInput:
    def test_invalid_json(self, client: TestClient) -> None:
        with connected(client) as peer:
            peer.send_raw("{not json")
            error = peer.recv()
            assert error["type"] == "error"
            assert error["payload"]["code"] == "invalid_json"
            peer.send("heartbeat")  # the connection survives
            assert peer.recv()["type"] == "heartbeat"

    @pytest.mark.parametrize("raw", ["[]", '"hello"', "42", "null"])
    def test_non_object_json(self, client: TestClient, raw: str) -> None:
        with connected(client) as peer:
            peer.send_raw(raw)
            assert peer.recv()["payload"]["code"] == "invalid_envelope"

    def test_missing_envelope_fields_list_the_locations(self, client: TestClient) -> None:
        with connected(client) as peer:
            peer.send_raw(json.dumps({"type": "heartbeat", "session_id": peer.session_id}))
            error = peer.recv()["payload"]
            assert error["code"] == "invalid_envelope"
            locations = {tuple(d["loc"]) for d in error["details"]}
            assert {("seq",), ("timestamp",), ("payload",)} <= locations

    def test_unknown_message_type(self, client: TestClient) -> None:
        with connected(client) as peer:
            peer.send_raw(json.dumps(envelope("self_destruct", peer.session_id, 5)))
            assert peer.recv()["payload"]["code"] == "invalid_envelope"

    def test_extra_envelope_fields_are_rejected(self, client: TestClient) -> None:
        with connected(client) as peer:
            data = envelope("heartbeat", peer.session_id, 5)
            data["admin"] = True
            peer.send_raw(json.dumps(data))
            assert peer.recv()["payload"]["code"] == "invalid_envelope"

    @pytest.mark.parametrize("seq", [0, -1, "7", 1.5, True, None])
    def test_bad_seq_values(self, client: TestClient, seq: object) -> None:
        with connected(client) as peer:
            data = envelope("heartbeat", peer.session_id, 5)
            data["seq"] = seq
            peer.send_raw(json.dumps(data))
            assert peer.recv()["payload"]["code"] == "invalid_envelope"

    def test_naive_timestamp_is_rejected(self, client: TestClient) -> None:
        with connected(client) as peer:
            data = envelope("heartbeat", peer.session_id, 5)
            data["timestamp"] = "2026-10-14T09:30:00"
            peer.send_raw(json.dumps(data))
            assert peer.recv()["payload"]["code"] == "invalid_envelope"

    def test_error_does_not_echo_the_offending_input(self, client: TestClient) -> None:
        with connected(client) as peer:
            data = envelope("heartbeat", peer.session_id, 5)
            data["timestamp"] = "SECRET-CANARY-VALUE"
            peer.send_raw(json.dumps(data))
            assert "SECRET-CANARY-VALUE" not in json.dumps(peer.recv())

    def test_session_id_mismatch(self, client: TestClient) -> None:
        with connected(client) as peer:
            peer.send_raw(json.dumps(envelope("heartbeat", "someone-elses-session", 9)))
            error = peer.recv()["payload"]
            assert error["code"] == "session_mismatch"
            assert error["ref_seq"] == 9

    def test_replayed_or_regressing_sequence_numbers(self, client: TestClient) -> None:
        with connected(client) as peer:  # hello used seq 1
            peer.send_raw(json.dumps(envelope("heartbeat", peer.session_id, 1)))
            assert peer.recv()["payload"]["code"] == "bad_sequence"
            peer.send_raw(json.dumps(envelope("heartbeat", peer.session_id, 10)))
            assert peer.recv()["type"] == "heartbeat"  # gaps are fine
            peer.send_raw(json.dumps(envelope("heartbeat", peer.session_id, 10)))
            assert peer.recv()["payload"]["code"] == "bad_sequence"
            peer.send_raw(json.dumps(envelope("heartbeat", peer.session_id, 4)))
            assert peer.recv()["payload"]["code"] == "bad_sequence"

    @pytest.mark.parametrize(
        "type_",
        [
            "agent_thought",
            "tool_call",
            "tool_result",
            "review_card",
            "error",
            "hello_ack",
            "telemetry_ack",
        ],
    )
    def test_clients_cannot_send_server_only_types(self, client: TestClient, type_: str) -> None:
        with connected(client) as peer:
            peer.send(type_, {})
            assert peer.recv()["payload"]["code"] == "invalid_direction"

    def test_bad_payloads(self, client: TestClient) -> None:
        with connected(client, greeted=False) as peer:
            peer.send("hello", {"client": "x"})
            error = peer.recv()["payload"]
            assert error["code"] == "invalid_payload"
            assert {tuple(d["loc"]) for d in error["details"]} >= {
                ("client_version",),
                ("protocol_version",),
            }
            peer.send("hello", {**HELLO, "surprise": 1})
            assert peer.recv()["payload"]["code"] == "invalid_payload"

    def test_heartbeat_payload_must_be_empty(self, client: TestClient) -> None:
        with connected(client) as peer:
            peer.send("heartbeat", {"x": 1})
            assert peer.recv()["payload"]["code"] == "invalid_payload"

    def test_binary_frames_are_refused(self, client: TestClient) -> None:
        with connected(client) as peer:
            peer.ws.send_bytes(b"\x00\x01")
            assert peer.recv()["payload"]["code"] == "invalid_json"

    def test_oversized_messages_close_the_connection(self, client: TestClient) -> None:
        with connected(client) as peer:
            peer.send_raw("x" * (256 * 1024 + 1))
            assert peer.recv()["payload"]["code"] == "message_too_large"
            with pytest.raises(WebSocketDisconnect) as info:
                peer.ws.receive_text()
            assert info.value.code == 1009

    def test_review_decision_is_validated_then_reported_as_not_implemented(
        self, client: TestClient
    ) -> None:
        with connected(client) as peer:
            peer.send("review_decision", {"finding_id": "f1", "decision": "maybe"})
            assert peer.recv()["payload"]["code"] == "invalid_payload"
            peer.send("review_decision", {"finding_id": "f1", "decision": "approve"})
            assert peer.recv()["payload"]["code"] == "not_implemented"

    def test_protocol_errors_are_audited_without_content(self, client: TestClient) -> None:
        with connected(client) as peer:
            peer.send_raw("{broken SECRET-CANARY")
            peer.recv()
        rows = audit_rows(client, "protocol_error")
        assert rows == [{"code": "invalid_json", "ref_seq": None}]


# --------------------------------------------------------------------------- telemetry


@pytest.fixture
def scoped_project(client: TestClient) -> str:
    project = client.post(
        "/api/projects",
        json={
            "name": "Lab",
            "scope": {"allowed_domains": ["example.com"], "allowed_cidrs": ["10.20.0.0/24"]},
        },
    ).json()
    return project["id"]


class TestTelemetry:
    PAGE = {
        "url": "https://app.example.com/login",
        "status_code": 200,
        "headers": {
            "Server": "Apache/2.4.49 (Unix)",
            "X-Powered-By": "PHP/7.4.3",
            "Set-Cookie": "session=SUPER-SECRET-COOKIE; HttpOnly",
            "Authorization": "Bearer SUPER-SECRET-TOKEN",
        },
        "script_urls": ["https://app.example.com/js/jquery-3.4.1.min.js"],
        "dom_markers": ["meta[generator]=WordPress 5.8", "<script>steal()</script>harmless"],
    }

    def test_in_scope_telemetry_is_acknowledged_and_logged_sanitized(
        self, client: TestClient, scoped_project: str
    ) -> None:
        with connected(client, scoped_project) as peer:
            peer.send("telemetry", self.PAGE)
            ack = peer.recv()
            assert ack["type"] == "telemetry_ack"
            assert ack["payload"]["ref_seq"] == 2
            audit_id = ack["payload"]["audit_id"]

        rows = audit_rows(client, "telemetry_received")
        assert len(rows) == 1
        logged = rows[0]["telemetry"]
        dumped = json.dumps(rows[0])
        assert "SUPER-SECRET-COOKIE" not in dumped
        assert "SUPER-SECRET-TOKEN" not in dumped
        assert "steal()" not in dumped
        assert logged["headers"]["Server"] == "Apache/2.4.49 (Unix)"  # signals are preserved
        assert logged["headers"]["Set-Cookie"] == "[REDACTED]"
        assert logged["dom_markers"][1] == "harmless"
        assert rows[0]["scope_rule"] == "example.com"
        assert audit_id >= 1

    def test_ip_telemetry_is_checked_against_cidrs(
        self, client: TestClient, scoped_project: str
    ) -> None:
        with connected(client, scoped_project) as peer:
            peer.send("telemetry", {"url": "http://10.20.0.7:8080/"})
            assert peer.recv()["type"] == "telemetry_ack"
            peer.send("telemetry", {"url": "http://10.20.1.7:8080/"})
            assert peer.recv()["payload"]["code"] == "out_of_scope"

    @pytest.mark.parametrize(
        "url",
        [
            "https://evil-example.com/",
            "https://example.com.evil.io/",
            "https://evil.io/?next=example.com",
            "https://example.com@evil.io/",
            "javascript:alert(1)",
        ],
    )
    def test_out_of_scope_telemetry_is_rejected_and_audited(
        self, client: TestClient, scoped_project: str, url: str
    ) -> None:
        with connected(client, scoped_project) as peer:
            peer.send("telemetry", {"url": url})
            error = peer.recv()
            assert error["payload"]["code"] == "out_of_scope"
            assert error["payload"]["ref_seq"] == 2
        assert len(audit_rows(client, "telemetry_rejected")) == 1
        assert audit_rows(client, "telemetry_received") == []

    def test_default_project_has_empty_scope_so_everything_is_rejected(
        self, client: TestClient
    ) -> None:
        with connected(client) as peer:
            peer.send("telemetry", {"url": "https://example.com/"})
            assert peer.recv()["payload"]["code"] == "out_of_scope"

    def test_scope_changes_apply_to_live_connections(self, client: TestClient) -> None:
        with connected(client, "default") as peer:
            peer.send("telemetry", {"url": "https://example.com/"})
            assert peer.recv()["payload"]["code"] == "out_of_scope"
            client.put(
                "/api/projects/default/scope",
                json={"allowed_domains": ["example.com"], "allowed_cidrs": []},
            )
            peer.send("telemetry", {"url": "https://example.com/"})
            assert peer.recv()["type"] == "telemetry_ack"
            client.put(
                "/api/projects/default/scope", json={"allowed_domains": [], "allowed_cidrs": []}
            )
            peer.send("telemetry", {"url": "https://example.com/"})
            assert peer.recv()["payload"]["code"] == "out_of_scope"

    @pytest.mark.parametrize(
        "payload",
        [
            {},
            {"url": ""},
            {"url": "https://example.com", "headers": {"a": 1}},
            {"url": "https://example.com", "script_urls": "not-a-list"},
            {"url": "https://example.com", "status_code": 42},
            {"url": "https://example.com", "extra": True},
            {"url": "https://example.com", "dom_markers": ["x"] * 201},
        ],
    )
    def test_invalid_telemetry_payloads(
        self, client: TestClient, scoped_project: str, payload: dict[str, Any]
    ) -> None:
        with connected(client, scoped_project) as peer:
            peer.send("telemetry", payload)
            assert peer.recv()["payload"]["code"] == "invalid_payload"
        assert audit_rows(client, "telemetry_received") == []

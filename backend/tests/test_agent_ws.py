"""The agent over the WebSocket: telemetry in, thoughts/calls/results/cards out, decisions back."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.agent_support import EXPECTED_SYNTHETIC, load_synthetic_nvd, target_telemetry
from tests.conftest import make_settings
from tests.test_ws import audit_actions, connected, wait_for_audit_action

T1_SCOPE = {"allowed_domains": ["t1.staging.example.test"], "allowed_cidrs": ["10.20.0.0/24"]}


@pytest.fixture
def agent_client(tmp_path: Path) -> Iterator[TestClient]:
    settings = make_settings(tmp_path, agent_enabled=True, recon_fixture_target="T1")
    with TestClient(create_app(settings)) as client:
        load_synthetic_nvd(client.app.state.engine)  # type: ignore[attr-defined]
        response = client.put("/api/projects/default/scope", json=T1_SCOPE)
        assert response.status_code == 200, response.text
        yield client


def drain_agent(peer: Any, limit: int = 400) -> list[dict[str, Any]]:
    """Messages up to and including the agent's closing '[system] Run finished' thought."""
    messages: list[dict[str, Any]] = []
    for _ in range(limit):
        message = peer.recv()
        messages.append(message)
        if message["type"] == "agent_thought" and message["payload"]["text"].startswith(
            "[system] Run finished"
        ):
            return messages
    raise AssertionError("the agent run never finished")


def telemetry_payload() -> dict[str, Any]:
    data = target_telemetry("T1")
    return {k: v for k, v in data.items()}


class TestAgentStream:
    def test_telemetry_starts_the_agent_and_streams_with_ordered_seq_numbers(
        self, agent_client: TestClient
    ) -> None:
        with connected(agent_client) as peer:
            peer.send("telemetry", telemetry_payload())
            messages = drain_agent(peer)
            types = [m["type"] for m in messages]
            assert types[0] == "telemetry_ack"
            for expected in ("agent_thought", "tool_call", "tool_result", "review_card"):
                assert expected in types, expected
            # hello_ack was seq 1; everything after is consecutive and in order
            assert [m["seq"] for m in messages] == list(range(2, 2 + len(messages)))
            assert all(m["session_id"] == peer.session_id for m in messages)
            cards = [m["payload"] for m in messages if m["type"] == "review_card"]
            assert {c["cve_id"] for c in cards} == EXPECTED_SYNTHETIC["T1"]
            assert all(c["status"] == "pending" and c["confidence"] >= 0.8 for c in cards)
            called = {m["payload"]["tool"] for m in messages if m["type"] == "tool_call"}
            assert called <= {
                "fingerprint_technologies",
                "crt_sh_lookup",
                "exposure_lookup",
                "nvd_cve_search",
            }

    def test_review_decisions_update_findings_and_log_the_human(
        self, agent_client: TestClient
    ) -> None:
        with connected(agent_client) as peer:
            peer.send("telemetry", telemetry_payload())
            cards = [m["payload"] for m in drain_agent(peer) if m["type"] == "review_card"]
            first, second = cards[0], cards[1]

            peer.send(
                "review_decision",
                {"finding_id": first["finding_id"], "decision": "approve", "note": "ok"},
            )
            updated = peer.recv()
            assert updated["type"] == "review_card"
            assert updated["payload"]["status"] == "approved"
            assert updated["payload"]["finding_id"] == first["finding_id"]

            peer.send("review_decision", {"finding_id": second["finding_id"], "decision": "reject"})
            assert peer.recv()["payload"]["status"] == "rejected"

            peer.send("review_decision", {"finding_id": first["finding_id"], "decision": "reject"})
            error = peer.recv()
            assert error["type"] == "error" and error["payload"]["code"] == "already_reviewed"

            peer.send("review_decision", {"finding_id": "does-not-exist", "decision": "approve"})
            assert peer.recv()["payload"]["code"] == "unknown_finding"
        actions = wait_for_audit_action(agent_client, "ws_disconnected")
        assert actions.count("review_decision") == 2

    def test_a_decision_from_another_projects_session_cannot_touch_the_finding(
        self, agent_client: TestClient
    ) -> None:
        with connected(agent_client) as peer:
            peer.send("telemetry", telemetry_payload())
            card = next(m["payload"] for m in drain_agent(peer) if m["type"] == "review_card")
        created = agent_client.post("/api/projects", json={"name": "other"})
        assert created.status_code in (200, 201), created.text
        with connected(agent_client, project_id=created.json()["id"]) as other:
            other.send("review_decision", {"finding_id": card["finding_id"], "decision": "approve"})
            assert other.recv()["payload"]["code"] == "unknown_finding"

    def test_out_of_scope_telemetry_never_reaches_the_agent(self, agent_client: TestClient) -> None:
        with connected(agent_client) as peer:
            peer.send("telemetry", {**telemetry_payload(), "url": "http://evil.example/"})
            assert peer.recv()["payload"]["code"] == "out_of_scope"
        actions = wait_for_audit_action(agent_client, "ws_disconnected")
        assert "agent_started" not in actions and "telemetry_rejected" in actions

    def test_the_agent_run_is_audited_end_to_end(self, agent_client: TestClient) -> None:
        with connected(agent_client) as peer:
            peer.send("telemetry", telemetry_payload())
            drain_agent(peer)
        actions = wait_for_audit_action(agent_client, "ws_disconnected")
        for expected in (
            "telemetry_received",
            "agent_started",
            "tool_call",
            "finding_created",
            "agent_finished",
        ):
            assert expected in actions, expected


class TestAgentDisabled:
    def test_with_the_agent_off_telemetry_only_gets_an_ack(self, client: TestClient) -> None:
        client.put("/api/projects/default/scope", json=T1_SCOPE)
        with connected(client) as peer:
            peer.send("telemetry", telemetry_payload())
            assert peer.recv()["type"] == "telemetry_ack"
            peer.send("heartbeat", {})
            assert peer.recv()["type"] == "heartbeat"  # nothing else was queued
        assert "agent_started" not in audit_actions(client)

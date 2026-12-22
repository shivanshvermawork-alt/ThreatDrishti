"""Phase 5 end to end: kill switch, scope authority, review decisions, advisory export.

A Python WebSocket client plays the extension: it sends the fixture telemetry, the agent runs on the
mock provider and the synthetic NVD data, review cards arrive, the "human" approves one and rejects
another, and the export contains the approved finding only.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app import ws as ws_module
from app.agent.llm.base import LLMReply, LLMRequest
from app.agent.store import create_finding
from app.db import create_audit_session
from app.export import approved_findings, build_export, render_markdown
from app.main import create_app
from app.models import (
    FINDING_APPROVED,
    FINDING_PENDING,
    FINDING_REJECTED,
    Finding,
    Project,
    utcnow,
)
from tests.agent_support import EXPECTED_SYNTHETIC, load_synthetic_nvd, target_telemetry
from tests.conftest import AUTH_HEADERS, make_settings
from tests.test_agent_ws import T1_SCOPE, drain_agent
from tests.test_ws import audit_rows, connected, wait_for_audit_action


def audit_actor(client: TestClient, action: str) -> str:
    from sqlalchemy import text

    engine = client.app.state.engine  # type: ignore[attr-defined]
    with engine.connect() as conn:
        return str(
            conn.execute(
                text("SELECT actor FROM audit_log WHERE action = :a ORDER BY id"), {"a": action}
            )
            .scalars()
            .first()
        )


@pytest.fixture
def agent_client(tmp_path: Path) -> Iterator[TestClient]:
    settings = make_settings(
        tmp_path, agent_enabled=True, recon_fixture_target="T1", reporter_name="Pat Example"
    )
    with TestClient(create_app(settings), headers=AUTH_HEADERS) as client:
        load_synthetic_nvd(client.app.state.engine)  # type: ignore[attr-defined]
        assert client.put("/api/projects/default/scope", json=T1_SCOPE).status_code == 200
        yield client


def telemetry() -> dict[str, Any]:
    return dict(target_telemetry("T1"))


# --------------------------------------------------------------------------- kill switch


class _NeverAnswers:
    """An LLM that hangs, so the agent is surely still running when the kill switch is pressed."""

    name = "hang"

    async def generate(self, request: LLMRequest) -> LLMReply:
        await asyncio.sleep(120)
        raise AssertionError("not reached")  # pragma: no cover


class TestKillSwitch:
    def test_halt_cancels_a_running_agent_and_audits_it(
        self, agent_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ws_module, "make_provider", lambda _settings: _NeverAnswers())
        with connected(agent_client) as peer:
            peer.send("telemetry", telemetry())
            assert peer.recv()["type"] == "telemetry_ack"
            started = peer.recv()
            assert started["type"] == "agent_status" and started["payload"]["state"] == "started"

            peer.send("halt", {"reason": "user pressed the kill switch"})
            ack = peer.recv()
            assert ack["type"] == "halt_ack" and ack["payload"]["agent_cancelled"] is True
        actions = wait_for_audit_action(agent_client, "ws_disconnected")
        assert "halted" in actions
        assert "agent_cancelled" in actions
        assert "agent_finished" not in actions, "a halted run must not look finished"
        assert "finding_created" not in actions
        row = audit_rows(agent_client, "halted")[0]
        assert audit_actor(agent_client, "halted") == "human"
        assert row["agent_was_running"] is True
        assert row["reason"] == "user pressed the kill switch"

    def test_halt_without_a_running_agent_still_audits_and_acknowledges(
        self, agent_client: TestClient
    ) -> None:
        with connected(agent_client) as peer:
            peer.send("halt", {})
            ack = peer.recv()
            assert ack["type"] == "halt_ack" and ack["payload"]["agent_cancelled"] is False
        actions = wait_for_audit_action(agent_client, "ws_disconnected")
        assert actions.count("halted") == 1 and "agent_cancelled" not in actions

    def test_halt_needs_a_valid_payload(self, agent_client: TestClient) -> None:
        with connected(agent_client) as peer:
            peer.send("halt", {"reason": "x" * 500})
            assert peer.recv()["payload"]["code"] == "invalid_payload"
            peer.send("halt", {"unexpected": True})
            assert peer.recv()["payload"]["code"] == "invalid_payload"

    def test_halt_must_come_after_hello(self, agent_client: TestClient) -> None:
        with connected(agent_client, greeted=False) as peer:
            peer.send("halt", {})
            assert peer.recv()["payload"]["code"] == "hello_required"

    def test_the_server_never_sends_halt_messages_as_a_client_message(self) -> None:
        from app.schemas import CLIENT_MESSAGE_TYPES, MessageType

        assert MessageType.HALT in CLIENT_MESSAGE_TYPES
        assert MessageType.HALT_ACK not in CLIENT_MESSAGE_TYPES


# --------------------------------------------------------------------------- scope authority


class TestBackendIsTheScopeAuthority:
    @pytest.mark.parametrize(
        "domain",
        [
            "*",
            "*.com",
            "com",
            "",
            "  ",
            "10.0.0.0/8",
            "1.2.3.4",
            "*.",
            "a b.example.com",
            "..",
            "*.*",
        ],
    )
    def test_rejected_scope_rules_leave_the_stored_scope_untouched(
        self, agent_client: TestClient, domain: str
    ) -> None:
        before = agent_client.get("/api/projects/default").json()["scope"]
        response = agent_client.put(
            "/api/projects/default/scope",
            json={"allowed_domains": ["fine.example.com", domain], "allowed_cidrs": []},
        )
        assert response.status_code == 422
        assert agent_client.get("/api/projects/default").json()["scope"] == before

    def test_the_backend_canonicalises_what_the_extension_sends(
        self, agent_client: TestClient
    ) -> None:
        response = agent_client.put(
            "/api/projects/default/scope",
            json={"allowed_domains": ["  Example.COM.  ", "example.com", "*.Sub.Example.org"]},
        )
        assert response.status_code == 200
        assert response.json()["scope"]["allowed_domains"] == ["example.com", "*.sub.example.org"]

    def test_telemetry_is_checked_against_the_stored_scope_whatever_the_extension_thinks(
        self, agent_client: TestClient
    ) -> None:
        # the extension would have captured this (it believes the host is in scope) ...
        agent_client.put(
            "/api/projects/default/scope",
            json={"allowed_domains": ["only-this.example.com"], "allowed_cidrs": []},
        )
        with connected(agent_client) as peer:
            peer.send("telemetry", telemetry())  # t1.staging.example.test
            error = peer.recv()
            assert error["payload"]["code"] == "out_of_scope"
        actions = wait_for_audit_action(agent_client, "ws_disconnected")
        assert "telemetry_rejected" in actions and "agent_started" not in actions


# --------------------------------------------------------------------------- export


def _finding(engine: Any, project_id: str, status: str, **overrides: Any) -> Finding:
    if "session_id" not in overrides:
        overrides["session_id"] = create_audit_session(engine, project_id).id
    values: dict[str, Any] = {
        "reviewed_at": utcnow() if status != FINDING_PENDING else None,
        "project_id": project_id,
        "title": "Apache HTTP Server 2.4.49: CVE-2099-0001",
        "description": "NVD text.\n\nWhy this was flagged: range match.",
        "technology": "Apache HTTP Server",
        "version": "2.4.49",
        "cve_id": "CVE-2099-0001",
        "severity": "critical",
        "confidence": 0.8,
        "confidence_breakdown": {"cpe_range_match": {"met": True, "weight": 0.4}},
        "evidence": [
            {
                "kind": "observed",
                "source": "header",
                "detail": "server: Apache/2.4.49",
                "weight": 0.9,
            },
            {
                "kind": "nvd_rule",
                "detail": "range match",
                "rule_id": 7,
                "matched_rule": {
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "kind": "range",
                    "rule_id": 7,
                    "checks": [
                        {"bound": "versionStartIncluding", "limit": "2.4.0", "satisfied": True},
                        {"bound": "versionEndExcluding", "limit": "2.4.50", "satisfied": True},
                    ],
                    "summary": "range match on apache http_server (>= 2.4.0; < 2.4.50)",
                },
                "nvd_data_as_of": "2026-10-14T08:00:00+00:00",
                "cvss_v3_score": 9.8,
                "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "cve_published": "2021-09-16T15:15:00+00:00",
            },
            {
                "kind": "observation",
                "url": "http://t1.staging.example.test:8080/",
                "captured_at": None,
            },
        ],
        "status": status,
    }
    values.update(overrides)
    return create_finding(engine, **values)


class TestExportContent:
    def test_only_approved_findings_are_exported(self, agent_client: TestClient) -> None:
        engine = agent_client.app.state.engine  # type: ignore[attr-defined]
        _finding(engine, "default", FINDING_APPROVED, cve_id="CVE-2099-0001", title="approved one")
        _finding(engine, "default", FINDING_PENDING, cve_id="CVE-2099-0002", title="pending one")
        _finding(engine, "default", FINDING_REJECTED, cve_id="CVE-2099-0003", title="rejected one")

        for fmt in ("json", "markdown"):
            body = agent_client.get(f"/api/projects/default/export?format={fmt}").text
            assert "CVE-2099-0001" in body
            assert "CVE-2099-0002" not in body and "pending one" not in body
            assert "CVE-2099-0003" not in body and "rejected one" not in body
        document = agent_client.get("/api/projects/default/export").json()
        assert document["advisory_count"] == 1
        assert [a["cve_ids"] for a in document["advisories"]] == [["CVE-2099-0001"]]

    def test_an_empty_export_says_so(self, agent_client: TestClient) -> None:
        document = agent_client.get("/api/projects/default/export").json()
        assert document["advisories"] == [] and document["advisory_count"] == 0
        markdown = agent_client.get("/api/projects/default/export?format=markdown").text
        assert "No approved findings" in markdown

    def test_json_structure(self, agent_client: TestClient) -> None:
        _finding(agent_client.app.state.engine, "default", FINDING_APPROVED, reviewer_note="seen")  # type: ignore[attr-defined]
        document = agent_client.get("/api/projects/default/export").json()
        assert document["format"] == "threatdrishti-advisory-export"
        assert document["reporter"] == "Pat Example"
        assert document["discovery_method"] == "passive observation"
        assert "nothing was" in document["disclaimer"].lower().replace("\n", " ") or (
            "Nothing was actively verified" in document["disclaimer"]
        )
        assert document["project"]["id"] == "default"
        advisory = document["advisories"][0]
        assert advisory["title"] == "Apache HTTP Server 2.4.49: CVE-2099-0001"
        assert advisory["affected_product"] == {
            "name": "Apache HTTP Server",
            "version": "2.4.49",
            "observed_at_url": "http://t1.staging.example.test:8080/",
        }
        assert advisory["severity"]["cvss_v3_score"] == 9.8
        assert advisory["severity"]["label"] == "critical"
        assert advisory["matched_rule"]["checks"][1]["limit"] == "2.4.50"
        assert advisory["nvd_data_as_of"] == "2026-10-14T08:00:00+00:00"
        assert advisory["discovery_method"] == "passive observation"
        assert advisory["timestamps"]["approved_at"]
        assert advisory["timestamps"]["finding_created_at"]
        assert advisory["reviewer_note"] == "seen"
        assert advisory["evidence"][0]["detail"] == "server: Apache/2.4.49"
        assert advisory["advisory_id"].startswith("TDAI-")

    def test_markdown_has_every_required_section(self, agent_client: TestClient) -> None:
        _finding(agent_client.app.state.engine, "default", FINDING_APPROVED)  # type: ignore[attr-defined]
        response = agent_client.get("/api/projects/default/export?format=markdown")
        assert response.headers["content-type"].startswith("text/markdown")
        assert "attachment" in response.headers["content-disposition"]
        text = response.text
        for expected in (
            "Reporter: Pat Example",
            "Discovery method: passive observation",
            "Affected product:** Apache HTTP Server 2.4.49",
            "CVSS v3 9.8",
            r"Matched rule:** range match on apache http\_server",
            "NVD data as of:** 2026-10-14T08:00:00+00:00",
            "### Evidence",
            "### Version checks",
            "versionEndExcluding 2.4.50: satisfied",
            "Disclaimer",
            "Nothing was actively verified",
        ):
            assert expected in text, expected

    def test_other_cve_ids_in_the_text_of_an_approved_finding_are_not_exported(
        self, agent_client: TestClient
    ) -> None:
        engine = agent_client.app.state.engine  # type: ignore[attr-defined]
        _finding(
            engine,
            "default",
            FINDING_APPROVED,
            description="Explains CVE-2099-0001 and also CVE-2099-0777 (rejected elsewhere).",
        )
        for fmt in ("json", "markdown"):
            body = agent_client.get(f"/api/projects/default/export?format={fmt}").text
            assert "CVE-2099-0001" in body and "CVE-2099-0777" not in body

    def test_free_text_from_the_page_cannot_inject_markup(self, agent_client: TestClient) -> None:
        engine = agent_client.app.state.engine  # type: ignore[attr-defined]
        _finding(
            engine,
            "default",
            FINDING_APPROVED,
            title="<img src=x onerror=alert(1)> [click](javascript:alert(1))",
            evidence=[{"kind": "observed", "detail": "<script>alert(1)</script> **bold**"}],
        )
        text = agent_client.get("/api/projects/default/export?format=markdown").text
        assert "<img" not in text and "<script" not in text
        assert "[click](" not in text

    def test_export_is_audited_and_validates_its_arguments(self, agent_client: TestClient) -> None:
        assert agent_client.get("/api/projects/default/export?format=pdf").status_code == 422
        assert agent_client.get("/api/projects/nope/export").status_code == 404
        agent_client.get("/api/projects/default/export")
        row = audit_rows(agent_client, "advisory_exported")[0]
        assert audit_actor(agent_client, "advisory_exported") == "human"
        assert row["advisories"] == 0

    def test_findings_of_other_projects_are_never_exported(self, agent_client: TestClient) -> None:
        engine = agent_client.app.state.engine  # type: ignore[attr-defined]
        other = agent_client.post("/api/projects", json={"name": "other"}).json()["id"]
        _finding(engine, other, FINDING_APPROVED, cve_id="CVE-2099-0009")
        assert agent_client.get("/api/projects/default/export").json()["advisories"] == []
        assert approved_findings(engine, other)[0].cve_id == "CVE-2099-0009"

    def test_the_builders_refuse_non_approved_findings_even_if_handed_them(
        self, agent_client: TestClient
    ) -> None:
        engine = agent_client.app.state.engine  # type: ignore[attr-defined]
        pending = _finding(engine, "default", FINDING_PENDING)
        rejected = _finding(engine, "default", FINDING_REJECTED)
        with Session(engine) as session:
            project = session.get(Project, "default")
        assert project is not None
        document = build_export(project, [pending, rejected])
        assert document["advisories"] == [] and "CVE-2099-0001" not in render_markdown(document)

    def test_the_session_filter(self, agent_client: TestClient) -> None:
        engine = agent_client.app.state.engine  # type: ignore[attr-defined]
        a = create_audit_session(engine, "default").id
        b = create_audit_session(engine, "default").id
        _finding(engine, "default", FINDING_APPROVED, session_id=a, cve_id="CVE-2099-0001")
        _finding(engine, "default", FINDING_APPROVED, session_id=b, cve_id="CVE-2099-0002")
        both = agent_client.get("/api/projects/default/export").json()
        only_a = agent_client.get(f"/api/projects/default/export?session_id={a}").json()
        assert both["advisory_count"] == 2
        assert [a["cve_ids"] for a in only_a["advisories"]] == [["CVE-2099-0001"]]


# --------------------------------------------------------------------------- the whole flow


class TestExtensionToExportEndToEnd:
    def test_telemetry_to_review_cards_to_approval_to_export(
        self, agent_client: TestClient
    ) -> None:
        with connected(agent_client) as peer:
            peer.send("telemetry", telemetry())
            messages = drain_agent(peer)
            kinds = [m["type"] for m in messages]
            assert kinds[0] == "telemetry_ack"
            assert kinds.count("agent_status") == 2 and kinds.count("round_summary") >= 1
            cards = [m["payload"] for m in messages if m["type"] == "review_card"]
            assert {c["cve_id"] for c in cards} == EXPECTED_SYNTHETIC["T1"]
            by_id = {c["cve_id"]: c for c in cards}
            approve, reject = by_id["CVE-2099-6001"], by_id["CVE-2099-6002"]
            assert approve["matched_rule"]["checks"] and approve["nvd_data_as_of"]

            peer.send(
                "review_decision",
                {"finding_id": approve["finding_id"], "decision": "approve", "note": "confirmed"},
            )
            decided = peer.recv()
            assert decided["type"] == "review_card" and decided["payload"]["status"] == "approved"
            # the card re-sent after a decision still carries everything the reviewer saw
            assert decided["payload"]["cvss_v3_score"] == approve["cvss_v3_score"]
            assert decided["payload"]["matched_rule"] == approve["matched_rule"]
            peer.send("review_decision", {"finding_id": reject["finding_id"], "decision": "reject"})
            assert peer.recv()["payload"]["status"] == "rejected"

        document = agent_client.get("/api/projects/default/export").json()
        assert [a["cve_ids"][0] for a in document["advisories"]] == ["CVE-2099-6001"]
        advisory = document["advisories"][0]
        assert advisory["reviewer_note"] == "confirmed"
        assert advisory["matched_rule"] == approve["matched_rule"]
        assert advisory["nvd_data_as_of"] == approve["nvd_data_as_of"]
        assert advisory["severity"]["cvss_v3_score"] == approve["cvss_v3_score"]
        assert advisory["affected_product"]["observed_at_url"] == telemetry()["url"]
        assert advisory["timestamps"]["approved_at"]
        markdown = agent_client.get("/api/projects/default/export?format=markdown").text
        assert "CVE-2099-6001" in markdown and "CVE-2099-6002" not in markdown

        # the panel can restore its cards after being reopened
        listed = agent_client.get("/api/projects/default/findings").json()["findings"]
        assert {f["cve_id"]: f["status"] for f in listed} == {
            "CVE-2099-6001": "approved",
            "CVE-2099-6002": "rejected",
        }
        pending_only = agent_client.get("/api/projects/default/findings?status=pending").json()
        assert pending_only["findings"] == []

    def test_a_decision_never_reaches_the_network(self, agent_client: TestClient) -> None:
        """The suite blocks non-loopback sockets; getting here shows none was opened."""
        with connected(agent_client) as peer:
            peer.send("telemetry", telemetry())
            card = next(m["payload"] for m in drain_agent(peer) if m["type"] == "review_card")
            peer.send("review_decision", {"finding_id": card["finding_id"], "decision": "approve"})
            assert json.dumps(peer.recv())  # got the updated card
        engine = agent_client.app.state.engine  # type: ignore[attr-defined]
        with Session(engine) as session:
            statuses = {f.status for f in session.exec(select(Finding)).all()}
        assert statuses <= {FINDING_APPROVED, FINDING_PENDING}

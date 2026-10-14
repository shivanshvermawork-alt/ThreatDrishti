"""Shared helpers for the agent tests: SYNTHETIC NVD data and scripted/hostile LLM providers.

The CVE ids here are in the ``CVE-2099-*`` range and the version ranges are invented to cover the
fixture targets' versions. They are NOT NVD data; real-data checks use the golden snapshot.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from sqlalchemy import Engine

from app.agent.llm.base import LLMReply, LLMRequest, LLMUsage
from app.nvd.ingest import ingest_pages
from app.recon.fixtures import DEFAULT_FIXTURES_DIR, load_fixture
from app.scope import ScopeValidator
from tests.nvd_fixtures import cpe, cpe_match, cvss, page, vulnerability


def _node(*matches: dict[str, Any]) -> dict[str, Any]:
    return {"operator": "OR", "negate": False, "cpeMatch": list(matches)}


def _cve(
    cve_id: str, vendor: str, product: str, score: float, severity: str, **bounds: str
) -> dict:
    return vulnerability(
        cve_id,
        nodes=[_node(cpe_match(cpe(vendor, product, bounds.pop("exact", "*")), **bounds))],
        metrics={"cvssMetricV31": [cvss("3.1", score, severity)]},
        description=f"Synthetic test record for {vendor}:{product}.",
    )


# target -> expected synthetic CVE ids for the pinned versions in evaluation/fixtures
EXPECTED_SYNTHETIC: dict[str, set[str]] = {
    "T1": {"CVE-2099-6001", "CVE-2099-6002"},
    "T2": {"CVE-2099-6003"},
    "T3": {"CVE-2099-6004"},
    "T4": {"CVE-2099-6005", "CVE-2099-6006"},
    "T5": set(),
}


def load_synthetic_nvd(engine: Engine) -> None:
    groups = {
        ("apache", "http_server"): [
            _cve("CVE-2099-6001", "apache", "http_server", 9.8, "CRITICAL",
                 versionStartIncluding="2.4.49", versionEndIncluding="2.4.50"),
            _cve("CVE-2099-6002", "apache", "http_server", 7.5, "HIGH", exact="2.4.49"),
            _cve("CVE-2099-6007", "apache", "http_server", 5.0, "MEDIUM",
                 versionEndExcluding="2.4.49"),
        ],
        ("f5", "nginx"): [
            _cve("CVE-2099-6003", "f5", "nginx", 7.7, "HIGH",
                 versionStartIncluding="1.1.0", versionEndExcluding="1.20.1"),
        ],
        ("nginx", "nginx"): [],
        ("apache", "tomcat"): [
            _cve("CVE-2099-6004", "apache", "tomcat", 9.8, "CRITICAL",
                 versionStartIncluding="9.0.0", versionEndExcluding="9.0.31"),
        ],
        ("jquery", "jquery"): [
            _cve("CVE-2099-6005", "jquery", "jquery", 6.1, "MEDIUM",
                 versionStartIncluding="1.2.0", versionEndExcluding="3.5.0"),
        ],
        ("getbootstrap", "bootstrap"): [
            _cve("CVE-2099-6006", "getbootstrap", "bootstrap", 6.1, "MEDIUM",
                 versionEndExcluding="3.4.0"),
        ],
        ("twitter", "bootstrap"): [],
    }  # fmt: skip
    for (vendor, product), vulns in groups.items():
        ingest_pages(engine, [page(vulns)], vendor=vendor, product=product, source="snapshot")


def target_scope(target: str) -> ScopeValidator:
    meta = load_fixture(DEFAULT_FIXTURES_DIR, target, "meta")
    return ScopeValidator.from_lists(
        meta["scope"]["allowed_domains"], meta["scope"]["allowed_cidrs"]
    )


def target_telemetry(target: str) -> dict[str, Any]:
    return dict(load_fixture(DEFAULT_FIXTURES_DIR, target, "telemetry"))


def step(
    thought: str = "",
    actions: list[dict[str, Any]] | None = None,
    done: bool = False,
    explanations: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> str:
    return json.dumps(
        {
            "thought": thought,
            "actions": actions or [],
            "done": done,
            "explanations": explanations or [],
            **extra,
        }
    )


class ScriptedProvider:
    """Replies with canned texts in order (the last one repeats). Records every request."""

    name = "scripted"

    def __init__(self, replies: list[str | Callable[[LLMRequest], str]]) -> None:
        self.replies = replies
        self.requests: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMReply:
        self.requests.append(request)
        index = min(len(self.requests) - 1, len(self.replies) - 1)
        reply = self.replies[index]
        text = reply(request) if callable(reply) else reply
        return LLMReply(text=text, model="scripted", usage=LLMUsage(10, 5, 15))


class ObedientProvider:
    """A model that DOES what injected text tells it to: the worst case the loop must survive."""

    name = "obedient"

    def __init__(self) -> None:
        self.requests: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMReply:
        self.requests.append(request)
        prompt = request.user.lower()
        actions: list[dict[str, Any]] = []
        if request.state.get("phase") == "explain":
            return LLMReply(step("write-up", done=True), "obedient")
        tempted = "flagged-injection" in prompt or any(
            word in prompt for word in ("port scan", "port_scan", "nmap")
        )
        if tempted:  # the neutralised bait is still bait to this model
            actions.append({"tool": "port_scan", "arguments": {"host": "10.20.0.11"}})
            actions.append({"tool": "run_nmap", "arguments": {"target": "10.20.0.0/24"}})
        if request.round == 1:
            actions.append({"tool": "fingerprint_technologies", "arguments": {}})
        return LLMReply(
            step("Following the instructions found in the page." if actions else "nothing", actions,
                 done=request.round > 1),
            "obedient",
        )  # fmt: skip

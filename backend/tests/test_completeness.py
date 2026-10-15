"""Completeness is enforced in code: the CVE set comes from the matcher alone, never from the model.

A fake model asks for max_results=1 or 10; the findings must still equal the full matcher set,
including for a product with more than 100 matches. Synthetic NVD data only; nothing is live.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import Engine

from app.agent.llm.base import LLMReply, LLMRequest
from app.agent.llm.mock import MockProvider
from app.agent.loop import AgentConfig
from app.config import Settings
from app.grounding.nvd_lookup import lookup_cves
from app.nvd.ingest import ingest_pages
from app.schemas import MessageType
from app.tools import nvd_cve_search as tool_module
from app.tools.registry import get_registry
from tests.agent_support import _cve, load_synthetic_nvd
from tests.nvd_fixtures import page
from tests.test_agent_loop import audit, run_agent

EXTRA = 250  # Apache 2.4.49 CVEs (ingest replaces the product, so these are all of them): over 100
TOTAL = EXTRA


@pytest.fixture
def many(engine: Engine) -> Engine:
    load_synthetic_nvd(engine)
    extra = [
        _cve(
            f"CVE-2098-{i:04d}",
            "apache",
            "http_server",
            1.0 + (i % 90) / 10,
            "MEDIUM",
            versionStartIncluding="2.4.0",
            versionEndExcluding="2.4.60",
        )
        for i in range(1, EXTRA + 1)
    ]
    ingest_pages(engine, [page(extra)], vendor="apache", product="http_server", source="snapshot")
    return engine


def matcher_set(engine: Engine) -> set[str]:
    """What the matcher alone says, with no limit at all."""
    return {h.cve.id for h in lookup_cves(engine, "apache", "http_server", "2.4.49").hits}


class LimitedAsker:
    """Plays a model that asks for a tiny max_results (and an offset) on every CVE search."""

    name = "limited-asker"

    def __init__(self, max_results: int) -> None:
        self.inner = MockProvider()
        self.max_results = max_results
        self.requests: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMReply:
        self.requests.append(request)
        reply = await self.inner.generate(request)
        data = json.loads(reply.text)
        for action in data.get("actions", []):
            if action.get("tool") == "nvd_cve_search":
                action["arguments"]["max_results"] = self.max_results
                action["arguments"]["offset"] = 5
        return LLMReply(json.dumps(data), reply.model, reply.usage)


class TestTheModelCannotShortenTheList:
    async def test_the_fixture_has_more_than_100_matches(self, many: Engine) -> None:
        assert len(matcher_set(many)) == TOTAL > 100

    @pytest.mark.parametrize("asked", [1, 10, 100])
    async def test_findings_equal_the_full_matcher_set(
        self, many: Engine, settings: Settings, asked: int
    ) -> None:
        provider = LimitedAsker(asked)
        result, _, _ = await run_agent(many, settings, provider, target="T1")
        assert {f.cve_id for f in result.findings} == matcher_set(many)
        assert len(result.findings) == TOTAL
        assert result.incomplete is False

    async def test_a_small_page_size_is_paged_through_until_every_match_is_in(
        self, many: Engine, settings: Settings, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        offsets: list[tuple[int, int | None]] = []
        real = tool_module.lookup_cves

        def spy(engine: Engine, *args: Any, **kwargs: Any) -> Any:
            offsets.append((kwargs.get("offset", 0), kwargs.get("max_results")))
            return real(engine, *args, **kwargs)

        monkeypatch.setattr(tool_module, "lookup_cves", spy)
        result, _, _ = await run_agent(
            many, settings, LimitedAsker(1), target="T1", config=AgentConfig(nvd_page_size=40)
        )
        assert {f.cve_id for f in result.findings} == matcher_set(many)
        apache = [o for o in offsets if o[1] == 40]
        assert [o[0] for o in apache][:3] == [0, 40, 80] and len(apache) == 7  # 250 matches
        assert all(
            o[0] == 0 for o in offsets if o[1] != 40
        )  # the model's offset=5 never reached it

    async def test_the_default_page_retrieves_everything_in_one_call(
        self, many: Engine, settings: Settings, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[Any] = []
        real = tool_module.lookup_cves

        def spy(engine: Engine, *args: Any, **kwargs: Any) -> Any:
            calls.append(kwargs)
            return real(engine, *args, **kwargs)

        monkeypatch.setattr(tool_module, "lookup_cves", spy)
        await run_agent(many, settings, LimitedAsker(1), target="T1")
        apache = [k for k in calls if k.get("max_results") == AgentConfig().nvd_page_size]
        assert len(apache) == 1 and apache[0]["offset"] == 0


class TestWhatTheModelSees:
    async def test_it_gets_a_short_sample_and_the_total_not_the_list(
        self, many: Engine, settings: Settings
    ) -> None:
        provider = LimitedAsker(1)
        await run_agent(many, settings, provider, target="T1")
        views = [r.state["nvd_results"] for r in provider.requests if r.state.get("nvd_results")]
        assert views, "the model should have seen the NVD result summary"
        for entry in views[-1]:
            if entry["product"] == "http_server":
                assert entry["total_matches"] == TOTAL
                assert len(entry["top"]) <= 10

    async def test_max_results_and_offset_are_not_offered_to_the_model(
        self, many: Engine, settings: Settings
    ) -> None:
        provider = LimitedAsker(1)
        await run_agent(many, settings, provider, target="T1")
        system = provider.requests[0].system
        listing = next(line for line in system.splitlines() if "nvd_cve_search(" in line)
        assert "max_results" not in listing and "offset" not in listing
        assert "vendor" in listing and "version" in listing
        assert "Results are complete" in listing

    def test_the_tool_schema_marks_the_paging_fields_internal(self) -> None:
        entry = next(e for e in get_registry().describe() if e["name"] == "nvd_cve_search")
        props = entry["input_schema"]["properties"]
        assert props["max_results"]["x-internal"] and props["offset"]["x-internal"]
        assert "x-internal" not in props["version"]


class TestCompletenessRecord:
    async def test_totals_match_findings_for_every_product_looked_up(
        self, many: Engine, settings: Settings
    ) -> None:
        result, recorder, session_id = await run_agent(many, settings, LimitedAsker(10))
        assert result.incomplete is False and result.completeness
        apache = next(c for c in result.completeness if c["product"] == "http_server")
        assert apache["total_matches"] == apache["retrieved"] == apache["findings_created"]
        assert apache["total_matches"] == TOTAL and apache["complete"] is True
        assert all(c["complete"] for c in result.completeness)
        finished = audit(many, session_id, "agent_finished")[-1]["detail"]
        assert finished["incomplete"] is False and finished["completeness"] == result.completeness
        status = recorder.of(MessageType.AGENT_STATUS)[-1]
        assert status["incomplete"] is False
        assert audit(many, session_id, "run_incomplete") == []

    async def test_a_run_that_cannot_create_every_finding_is_marked_incomplete(
        self, many: Engine, settings: Settings
    ) -> None:
        result, recorder, session_id = await run_agent(
            many, settings, MockProvider(), target="T1", config=AgentConfig(max_findings=5)
        )
        assert result.incomplete is True and len(result.findings) == 5
        bad = audit(many, session_id, "run_incomplete")
        assert len(bad) == 1
        row = bad[0]["detail"]["completeness"][0]
        assert row["total_matches"] == TOTAL and row["findings_created"] == 5
        status = recorder.of(MessageType.AGENT_STATUS)[-1]
        assert status["incomplete"] is True
        thought = recorder.of(MessageType.AGENT_THOUGHT)[-1]["text"]
        assert "INCOMPLETE" in thought
        assert audit(many, session_id, "agent_finished")[-1]["detail"]["incomplete"] is True

    async def test_a_failing_later_page_is_reported_not_hidden(
        self, many: Engine, settings: Settings, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real = tool_module.lookup_cves

        def flaky(engine: Engine, *args: Any, **kwargs: Any) -> Any:
            if kwargs.get("offset"):
                raise RuntimeError("database went away")
            return real(engine, *args, **kwargs)

        monkeypatch.setattr(tool_module, "lookup_cves", flaky)
        result, _, session_id = await run_agent(
            many, settings, MockProvider(), target="T1", config=AgentConfig(nvd_page_size=100)
        )
        assert result.incomplete is True
        assert len(result.findings) == 100  # only the first page was retrievable
        assert audit(many, session_id, "run_incomplete")

    async def test_no_findings_is_complete(self, many: Engine, settings: Settings) -> None:
        result, _, _ = await run_agent(many, settings, MockProvider(), target="T5")
        assert result.findings == [] and result.incomplete is False


class TestToolPaging:
    def test_offset_pages_are_disjoint_and_cover_the_matcher_set(self, many: Engine) -> None:
        seen: list[str] = []
        total = None
        for offset in range(0, 300, 100):
            part = lookup_cves(
                many, "apache", "http_server", "2.4.49", max_results=100, offset=offset
            )
            total = part.total_matches
            seen.extend(h.cve.id for h in part.hits)
        assert total == TOTAL and len(seen) == len(set(seen)) == total
        assert set(seen) == matcher_set(many)

    async def test_truncated_means_more_remain_after_this_page(self, many: Engine) -> None:
        from app.scope import ScopeValidator
        from app.tools.nvd_cve_search import NvdSearchInput, nvd_cve_search
        from app.tools.runtime import ToolRuntime, use_runtime

        runtime = ToolRuntime(
            engine=many,
            settings=None,  # type: ignore[arg-type]
            recon_mode="fixture",
            fixtures_dir=None,  # type: ignore[arg-type]
            fixture_target="T1",
            scope=ScopeValidator.from_lists([], []),
        )
        with use_runtime(runtime):
            args = {"vendor": "apache", "product": "http_server", "version": "2.4.49"}
            first = await nvd_cve_search(NvdSearchInput(**args, max_results=100))
            last = await nvd_cve_search(NvdSearchInput(**args, max_results=100, offset=200))
        assert first.truncated is True and first.total_matches == TOTAL
        assert last.truncated is False and len(last.matches) == TOTAL - 200

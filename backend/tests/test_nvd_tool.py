"""nvd_cve_search and the DB lookup on SYNTHETIC NVD-shaped data (invented acme products)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.grounding.explain_index import search_descriptions
from app.grounding.nvd_lookup import lookup_cves, verify_cve
from app.models import Cve
from app.nvd.ingest import ingest_pages
from app.scope import ScopeValidator
from app.tools.registry import build_default_registry
from app.tools.runtime import ToolRuntime, use_runtime
from tests.nvd_fixtures import cpe, cpe_match, cvss, page, vulnerability

SCOPE = ScopeValidator.from_lists([], [])
AS_OF = datetime(2099, 6, 1, 12, 0, tzinfo=UTC)


def node(*matches: dict, operator: str = "OR") -> dict:
    return {"operator": operator, "negate": False, "cpeMatch": list(matches)}


def synthetic_page() -> dict:
    ws = lambda v="*", **b: cpe_match(cpe("acme", "widget_server", v), **b)  # noqa: E731
    return page(
        [
            vulnerability(  # range, high score
                "CVE-2099-1001",
                nodes=[node(ws(versionStartIncluding="2.4.49", versionEndExcluding="2.4.51"))],
                metrics={"cvssMetricV31": [cvss("3.1", 9.8, "CRITICAL")]},
                description="Synthetic range CVE.",
            ),
            vulnerability(  # exact, medium
                "CVE-2099-1002",
                nodes=[node(ws("2.4.49"))],
                metrics={"cvssMetricV31": [cvss("3.1", 5.3, "MEDIUM")]},
            ),
            vulnerability(  # fixed before our version
                "CVE-2099-1003",
                nodes=[node(ws(versionEndExcluding="2.4.49"))],
                metrics={"cvssMetricV31": [cvss("3.1", 7.5, "HIGH")]},
            ),
            vulnerability(  # no score at all
                "CVE-2099-1004",
                nodes=[node(ws(versionEndIncluding="2.4.49"))],
            ),
            vulnerability(  # rejected
                "CVE-2099-1005",
                nodes=[node(ws(versionEndIncluding="9.9.9"))],
                status="Rejected",
            ),
            vulnerability(  # needs a platform we cannot observe
                "CVE-2099-1006",
                operator="AND",
                nodes=[
                    node(ws(versionEndExcluding="3.0")),
                    node(
                        cpe_match(cpe("acme", "os", "9", part="o"), vulnerable=False),
                    ),
                ],
                metrics={"cvssMetricV31": [cvss("3.1", 6.0, "MEDIUM")]},
            ),
            vulnerability(  # a different product of the same vendor
                "CVE-2099-1007",
                nodes=[node(cpe_match(cpe("acme", "other_thing"), versionEndExcluding="9"))],
            ),
            vulnerability(  # unorderable bound
                "CVE-2099-1008",
                nodes=[node(ws(versionStartIncluding="2.4.x"))],
            ),
        ]
    )


@pytest.fixture
def loaded(engine: Engine) -> Engine:
    ingest_pages(
        engine,
        [synthetic_page()],
        vendor="acme",
        product="widget_server",
        source="snapshot",
        synced_at=AS_OF,
    )
    return engine


@pytest.fixture
def runtime(loaded: Engine, tmp_path: Path, settings: Settings) -> Iterator[ToolRuntime]:
    with use_runtime(ToolRuntime(engine=loaded, settings=settings)) as rt:
        yield rt


async def call(**args: object):  # type: ignore[no-untyped-def]
    args.setdefault("vendor", "acme")
    args.setdefault("product", "widget_server")
    return await build_default_registry().call("nvd_cve_search", args, scope=SCOPE)


class TestLookup:
    def test_matches_by_rule_only(self, loaded: Engine) -> None:
        result = lookup_cves(loaded, "acme", "widget_server", "2.4.49")
        assert [h.cve.id for h in result.hits] == [
            "CVE-2099-1001",  # 9.8
            "CVE-2099-1006",  # 6.0 (conditional)
            "CVE-2099-1002",  # 5.3
            "CVE-2099-1004",  # no score sorts last
        ]
        assert result.total_matches == 4

    def test_rejected_and_other_products_and_unorderable_are_excluded(self, loaded: Engine) -> None:
        result = lookup_cves(loaded, "acme", "widget_server", "2.4.49")
        ids = {h.cve.id for h in result.hits}
        assert not ids & {"CVE-2099-1005", "CVE-2099-1007", "CVE-2099-1008", "CVE-2099-1003"}
        assert result.uncomparable_count == 1

    def test_version_after_the_fix_drops_the_range_cve(self, loaded: Engine) -> None:
        ids = {h.cve.id for h in lookup_cves(loaded, "acme", "widget_server", "2.4.51").hits}
        assert "CVE-2099-1001" not in ids and "CVE-2099-1002" not in ids
        assert "CVE-2099-1006" in ids

    def test_unknown_version_matches_nothing(self, loaded: Engine) -> None:
        for version in [None, "", "unknown", "*"]:
            result = lookup_cves(loaded, "acme", "widget_server", version)
            assert result.status == "needs_version" and result.hits == ()

    def test_unsynced_product_is_no_data_not_clean(self, loaded: Engine) -> None:
        result = lookup_cves(loaded, "acme", "never_synced", "1.0")
        assert result.status == "no_data" and not result.product_in_database

    def test_garbage_input_does_not_raise(self, loaded: Engine) -> None:
        for args in [(None, None, None), ("", "", ""), ("a" * 5000, "b", "c"), (1, 2, 3)]:
            assert lookup_cves(loaded, *args).hits == ()

    def test_conditions_are_exposed(self, loaded: Engine) -> None:
        result = lookup_cves(loaded, "acme", "widget_server", "2.4.49")
        conditional = next(h for h in result.hits if h.cve.id == "CVE-2099-1006")
        assert conditional.verdict.conditions == ("cpe:2.3:o:acme:os:9:*:*:*:*:*:*:*",)

    def test_max_results_truncates_but_reports_the_total(self, loaded: Engine) -> None:
        result = lookup_cves(loaded, "acme", "widget_server", "2.4.49", max_results=2)
        assert len(result.hits) == 2 and result.total_matches == 4

    def test_sync_timestamp(self, loaded: Engine) -> None:
        assert lookup_cves(loaded, "acme", "widget_server", "2.4.49").nvd_data_as_of == AS_OF


class TestVerify:
    def test_existing_matching_cve(self, loaded: Engine) -> None:
        cve, verdict = verify_cve(loaded, "cve-2099-1001", "acme", "widget_server", "2.4.50")
        assert cve is not None and verdict.matched

    def test_existing_cve_that_does_not_apply(self, loaded: Engine) -> None:
        cve, verdict = verify_cve(loaded, "CVE-2099-1001", "acme", "widget_server", "2.4.51")
        assert cve is not None and not verdict.matched

    def test_made_up_cve_is_rejected(self, loaded: Engine) -> None:
        cve, verdict = verify_cve(loaded, "CVE-2099-9999", "acme", "widget_server", "2.4.50")
        assert cve is None and not verdict.matched
        assert "not in the local" in verdict.reason

    def test_cve_of_another_product_is_rejected(self, loaded: Engine) -> None:
        _, verdict = verify_cve(loaded, "CVE-2099-1001", "acme", "gadget", "2.4.50")
        assert not verdict.matched

    def test_rejected_cve_is_refused(self, loaded: Engine) -> None:
        _, verdict = verify_cve(loaded, "CVE-2099-1005", "acme", "widget_server", "1.0")
        assert not verdict.matched

    @pytest.mark.parametrize("junk", [None, "", 5, "'; DROP TABLE cve;--", "CVE-" + "9" * 500])
    def test_junk_ids_do_not_raise(self, loaded: Engine, junk: object) -> None:
        _, verdict = verify_cve(loaded, junk, "acme", "widget_server", "2.4.50")
        assert not verdict.matched


class TestTool:
    async def test_output_shape(self, runtime: ToolRuntime) -> None:
        out = await call(version="2.4.49")
        assert out.status == "ok" and out.lookup_status == "ok"
        assert out.source == "nvd_local"
        assert out.nvd_data_as_of == AS_OF
        assert out.total_matches == 4 and not out.truncated
        top = out.matches[0]
        assert (top.cve_id, top.cvss_v3_score, top.severity) == ("CVE-2099-1001", 9.8, "CRITICAL")
        assert top.summary == "Synthetic range CVE."
        assert top.source == "nvd_local"
        assert top.matched_rule.kind == "range"
        assert top.version_range.start_including == "2.4.49"
        assert top.version_range.end_excluding == "2.4.51"
        assert {c.bound for c in top.matched_rule.checks} == {"start_including", "end_excluding"}

    async def test_unknown_version(self, runtime: ToolRuntime) -> None:
        out = await call(version="unknown")
        assert out.lookup_status == "needs_version" and out.matches == []
        assert out.message and "never matched" in out.message

    async def test_unsynced_product_message(self, runtime: ToolRuntime) -> None:
        out = await call(product="never_synced", version="1.0")
        assert out.lookup_status == "no_data"
        assert out.message and "NOT the same as 'no vulnerabilities'" in out.message

    async def test_truncation(self, runtime: ToolRuntime) -> None:
        out = await call(version="2.4.49", max_results=1)
        assert len(out.matches) == 1 and out.truncated and out.total_matches == 4

    async def test_conditions_surface_in_output(self, runtime: ToolRuntime) -> None:
        out = await call(version="2.4.49")
        conditional = next(m for m in out.matches if m.cve_id == "CVE-2099-1006")
        assert conditional.unverified_conditions

    @pytest.mark.parametrize("version", ["2.4.49", "2.4.50", "2.4.51", "1.0", "99"])
    async def test_every_returned_cve_exists_in_the_cve_table(
        self, runtime: ToolRuntime, version: str
    ) -> None:
        out = await call(version=version)
        with Session(runtime.engine) as session:
            known = set(session.execute(select(Cve.id)).scalars())
        assert {m.cve_id for m in out.matches} <= known

    def test_tool_module_imports_no_network_client(self) -> None:
        import ast

        import app.tools.nvd_cve_search as module

        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        imported = {
            (n.module or "") if isinstance(n, ast.ImportFrom) else a.name
            for n in ast.walk(tree)
            if isinstance(n, ast.Import | ast.ImportFrom)
            for a in (n.names if isinstance(n, ast.Import) else [n])
        }
        assert not any(name.startswith(("httpx", "app.clients")) for name in imported)


class TestExplanationIndex:
    def test_finds_text_but_is_not_a_verdict_source(self, loaded: Engine) -> None:
        hits = search_descriptions(loaded, "synthetic range")
        assert hits and hits[0][0] == "CVE-2099-1001"

    @pytest.mark.parametrize(
        "query", ["", "   ", '"', "AND OR NOT", "a*", "x' OR 1=1 --", "(((", "NEAR("]
    )
    def test_hostile_queries_do_not_raise(self, loaded: Engine, query: str) -> None:
        assert isinstance(search_descriptions(loaded, query), list)

    def test_matcher_modules_do_not_import_the_index(self) -> None:
        root = Path(__file__).resolve().parents[1] / "app"
        for name in [
            "grounding/cpe_matcher.py",
            "grounding/nvd_lookup.py",
            "grounding/versions.py",
        ]:
            assert "explain_index" not in (root / name).read_text(encoding="utf-8"), name

    def test_index_is_refilled_for_an_existing_database(self, loaded: Engine) -> None:
        from sqlalchemy import text

        from app.grounding.explain_index import ensure_index

        with loaded.begin() as conn:
            conn.execute(text("DROP TABLE cve_fts"))
        assert ensure_index(loaded) is True
        assert search_descriptions(loaded, "synthetic range")

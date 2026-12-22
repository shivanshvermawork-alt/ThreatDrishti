"""Item 1: fix guidance and the version-vs-range bar. Explanation only: never a verdict."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest

from app.agent import loop as agent_loop
from app.grounding import fixed_in
from app.grounding.fixed_in import build_range_bar, derive_fixed_in
from app.grounding.nvd_lookup import lookup_cves
from tests.test_agent_loop import nvd, run_agent  # noqa: F401 - nvd is a fixture


def rule(kind: str, **bounds: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "criteria": "cpe:2.3:a:acme:web:*:*:*:*:*:*:*:*",
        "checks": [{"bound": b, "limit": v, "satisfied": True} for b, v in bounds.items()],
    }


class TestDeriveFixedIn:
    def test_end_excluding_is_the_fixed_version(self) -> None:
        got = derive_fixed_in([rule("range", start_including="2.4.0", end_excluding="2.4.50")])
        assert got == {
            "status": "fixed_in",
            "version": "2.4.50",
            "text": "fixed in: 2.4.50 or later",
        }

    def test_end_including_only_says_no_fix_stated(self) -> None:
        got = derive_fixed_in([rule("range", end_including="2.4.50")])
        assert got["status"] == "no_fix_stated" and got["version"] == "2.4.50"
        assert got["text"] == "no fixed version stated in NVD; at least newer than 2.4.50"

    def test_exact_version_says_no_fix_stated(self) -> None:
        got = derive_fixed_in([rule("exact", version="2.4.49")])
        assert got["status"] == "no_fix_stated" and got["version"] == "2.4.49"

    @pytest.mark.parametrize(
        "rules",
        [
            [rule("range", start_including="1.0.0")],
            [rule("range", start_excluding="1.0.0")],
            [rule("any_version")],
            [rule("range", end_excluding="2.0.0"), rule("range", start_including="1.0.0")],
            [],
        ],
    )
    def test_open_ended_or_missing_is_unknown(self, rules: list[dict[str, Any]]) -> None:
        got = derive_fixed_in(rules)
        assert got["status"] == "unknown" and got["version"] is None
        assert got["text"].startswith("unknown")

    def test_several_ranges_need_the_highest_ceiling(self) -> None:
        got = derive_fixed_in(
            [rule("range", end_excluding="2.4.10"), rule("range", end_excluding="2.4.50")]
        )
        assert got["version"] == "2.4.50" and got["status"] == "fixed_in"

    def test_an_inclusive_ceiling_above_an_exclusive_one_wins(self) -> None:
        got = derive_fixed_in(
            [rule("range", end_excluding="2.4.10"), rule("exact", version="2.4.49")]
        )
        assert got["status"] == "no_fix_stated" and got["version"] == "2.4.49"

    def test_a_tie_between_inclusive_and_exclusive_is_not_a_fix(self) -> None:
        got = derive_fixed_in(
            [rule("range", end_excluding="2.4.10"), rule("range", end_including="2.4.10")]
        )
        assert got["status"] == "no_fix_stated"

    def test_distribution_style_versions_are_kept_verbatim(self) -> None:
        got = derive_fixed_in([rule("range", end_excluding="9.0.35-3.39.1")])
        assert got["version"] == "9.0.35-3.39.1"


class TestRangeBar:
    def test_closed_range_places_the_observed_version(self) -> None:
        bar = build_range_bar(
            [rule("range", start_including="2.4.0", end_excluding="2.4.50")], "2.4.25"
        )
        (rng,) = bar["ranges"]
        assert (rng["lower"], rng["upper"]) == ("2.4.0", "2.4.50")
        assert rng["lower_inclusive"] and not rng["upper_inclusive"]
        assert 0.4 < rng["position"] < 0.6
        assert "2.4.25" in bar["text"] and "excluded" in bar["text"] and "included" in bar["text"]
        assert bar["schematic"] == "not to scale"

    def test_exact_match(self) -> None:
        bar = build_range_bar([rule("exact", version="2.4.49")], "2.4.49")
        (rng,) = bar["ranges"]
        assert rng["exact"] and rng["position"] is None
        assert "single affected version 2.4.49" in bar["text"]

    def test_open_ended_has_no_upper_bound_and_no_position(self) -> None:
        bar = build_range_bar([rule("range", start_including="1.0.0")], "2.0.0")
        (rng,) = bar["ranges"]
        assert rng["upper"] is None and rng["position"] is None
        assert "no upper limit" in bar["text"]

    def test_no_lower_bound(self) -> None:
        bar = build_range_bar([rule("range", end_excluding="2.4.50")], "2.4.49")
        assert bar["ranges"][0]["lower"] is None and "from the first release" in bar["text"]

    def test_multiple_ranges_and_duplicates(self) -> None:
        a = rule("range", start_including="1.0.0", end_excluding="1.5.0")
        b = rule("exact", version="1.2.0")
        assert len(build_range_bar([a, b, a], "1.2.0")["ranges"]) == 2

    def test_unparseable_versions_do_not_crash_and_give_no_position(self) -> None:
        bar = build_range_bar([rule("range", start_including="x.y", end_excluding="z")], "1.0.0")
        assert bar["ranges"][0]["position"] is None

    def test_position_is_clamped(self) -> None:
        bar = build_range_bar(
            [rule("range", start_including="2.0.0", end_excluding="3.0.0")], "9.0.0"
        )
        assert bar["ranges"][0]["position"] == 1.0


class TestInTheFinding:
    async def test_cards_carry_fixed_in_range_bar_and_caveat(self, nvd: Any, settings: Any) -> None:  # noqa: F811
        result, recorder, _ = await run_agent(nvd, settings, target="T2")
        card = recorder.of(agent_loop.MessageType.REVIEW_CARD)[0]
        assert card["fixed_in"]["status"] == "fixed_in" and card["fixed_in"]["version"] == "1.20.1"
        assert card["range_bar"]["observed"] == "1.20.0"
        assert "backport" in card["distro_caveat"].lower()
        assert result.findings

    async def test_t1_findings_without_a_fixed_version_say_so(
        self, nvd: Any, settings: Any
    ) -> None:  # noqa: F811
        _, recorder, _ = await run_agent(nvd, settings, target="T1")
        by_cve = {c["cve_id"]: c for c in recorder.of(agent_loop.MessageType.REVIEW_CARD)}
        assert by_cve["CVE-2099-6001"]["fixed_in"]["status"] == "no_fix_stated"
        assert by_cve["CVE-2099-6002"]["fixed_in"]["text"].startswith("no fixed version stated")

    def test_the_export_has_fix_guidance_and_the_caveat(self, client: Any) -> None:
        from app.agent.store import create_finding
        from app.db import create_audit_session
        from app.models import FINDING_APPROVED, utcnow

        engine = client.app.state.engine
        evidence = [
            {
                "kind": "nvd_rule",
                "detail": "x",
                "fixed_in": {
                    "status": "fixed_in",
                    "version": "2.4.51",
                    "text": "fixed in: 2.4.51 or later",
                },
                "range_bar": build_range_bar([rule("range", end_excluding="2.4.51")], "2.4.49"),
            }
        ]
        create_finding(
            engine,
            session_id=create_audit_session(engine, "default").id,
            project_id="default",
            title="t",
            technology="Apache",
            version="2.4.49",
            cve_id="CVE-2099-0001",
            severity="high",
            confidence=0.8,
            evidence=evidence,
            status=FINDING_APPROVED,
            reviewed_at=utcnow(),
        )
        advisory = client.get("/api/projects/default/export").json()["advisories"][0]
        assert advisory["fixed_in"]["version"] == "2.4.51"
        assert advisory["affected_ranges"]["ranges"][0]["upper"] == "2.4.51"
        assert "backport" in advisory["backport_caveat"].lower()
        markdown = client.get("/api/projects/default/export?format=markdown").text
        assert "fixed in: 2.4.51 or later" in markdown and "Backport caveat" in markdown


class TestNeverChangesTheVerdict:
    async def test_breaking_the_guidance_does_not_change_which_cves_are_found(
        self,
        nvd: Any,  # noqa: F811
        settings: Any,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        normal, _, _ = await run_agent(nvd, settings, target="T1")

        def boom(*_a: Any, **_k: Any) -> Any:
            raise RuntimeError("guidance exploded")

        monkeypatch.setattr(agent_loop, "derive_fixed_in", boom)
        monkeypatch.setattr(agent_loop, "build_range_bar", boom)
        broken, recorder, _ = await run_agent(nvd, settings, target="T1")
        assert {f.cve_id for f in broken.findings} == {f.cve_id for f in normal.findings}
        assert recorder.of(agent_loop.MessageType.REVIEW_CARD)[0]["fixed_in"]["status"] == "unknown"

    def test_the_lookup_and_gate_do_not_import_the_guidance(self) -> None:
        root = Path(fixed_in.__file__).parent
        for name in ("cpe_matcher.py", "nvd_lookup.py", "gate.py", "versions.py"):
            tree = ast.parse((root / name).read_text(encoding="utf-8"))
            imported = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {
                a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
            }
            assert not any("fixed_in" in m for m in imported), name

    def test_the_guidance_module_reads_no_database(self) -> None:
        text = Path(fixed_in.__file__).read_text(encoding="utf-8")
        for forbidden in ("sqlalchemy", "sqlmodel", "app.db", "nvd_lookup", "cpe_matcher"):
            assert forbidden not in text, forbidden

    def test_lookup_results_do_not_depend_on_it(self, nvd: Any) -> None:  # noqa: F811
        before = {h.cve.id for h in lookup_cves(nvd, "apache", "http_server", "2.4.49").hits}
        derive_fixed_in([rule("range", end_excluding="9.9.9")])
        after = {h.cve.id for h in lookup_cves(nvd, "apache", "http_server", "2.4.49").hits}
        assert before == after and before

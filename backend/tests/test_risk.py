"""Item 2: CISA KEV and FIRST EPSS as display-only context.

All data here is SYNTHETIC (``CVE-2099-*`` ids, invented scores); the formats mirror the real sources.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.agent import loop as agent_loop
from app.clients.epss_client import BATCH, EpssClient, EpssError
from app.clients.kev_client import KevClient, KevError
from app.db import create_db_engine, init_db
from app.models import Epss, Kev, RiskSyncState
from app.nvd.cli import build_parser
from app.risk import lookup as risk_lookup
from app.risk import store
from app.risk.lookup import no_data, rank_by_risk, risk_for, risk_sort_key
from tests.test_agent_loop import nvd, run_agent  # noqa: F401 - nvd is a fixture

GOLDEN = Path(__file__).resolve().parents[2] / "extension" / "tests" / "golden" / "risk-order.json"

SYNTHETIC_KEV = {
    "title": "SYNTHETIC test catalog",
    "catalogVersion": "2099.01.01",
    "dateReleased": "2026-10-13T19:10:43.6568Z",
    "count": 3,
    "vulnerabilities": [
        {
            "cveID": "CVE-2099-6002",
            "vendorProject": "Acme",
            "product": "Web",
            "vulnerabilityName": "Acme Web path traversal",
            "dateAdded": "2026-10-01",
            "dueDate": "2026-10-22",
            "knownRansomwareCampaignUse": "Known",
            "notes": "synthetic",
            "extraField": "ignored",
        },
        {
            "cveID": "CVE-2099-6900",
            "dateAdded": "2026-09-30",
            "knownRansomwareCampaignUse": "Weird",
        },
        {"cveID": "not-a-cve"},
        "garbage",
    ],
}
SYNTHETIC_EPSS = [
    {
        "cve": "CVE-2099-6001",
        "epss": "0.500000000",
        "percentile": "0.900000000",
        "date": "2026-10-14",
    },
    {
        "cve": "CVE-2099-6002",
        "epss": "0.010000000",
        "percentile": "0.400000000",
        "date": "2026-10-14",
    },
    {"cve": "CVE-2099-6003", "epss": "1.5", "percentile": "0.5", "date": "2026-10-14"},
    {"cve": "bad", "epss": "0.1", "percentile": "0.1"},
    {"cve": "CVE-2099-6004", "epss": "x", "percentile": "0.1"},
]


# --------------------------------------------------------------------------- parsing and loading


class TestParsingAndLoading:
    def test_kev_parsing_keeps_valid_entries_and_counts_the_rest(self) -> None:
        rows, skipped, as_of = store.parse_kev(SYNTHETIC_KEV)
        assert [r["cve_id"] for r in rows] == ["CVE-2099-6002", "CVE-2099-6900"]
        assert skipped == 2 and as_of == "2026-10-13"
        assert (
            rows[0]["known_ransomware_use"] == "Known"
            and rows[1]["known_ransomware_use"] == "Unknown"
        )
        assert rows[0]["due_date"] == "2026-10-22"

    def test_epss_parsing_rejects_out_of_range_and_malformed_rows(self) -> None:
        rows, skipped = store.parse_epss(SYNTHETIC_EPSS)
        assert {r["cve_id"] for r in rows} == {"CVE-2099-6001", "CVE-2099-6002"}
        assert skipped == 3
        assert rows[0]["score"] == 0.5 and rows[0]["percentile"] == 0.9

    def test_loading_replaces_kev_as_a_whole_and_records_the_date(self, engine: Engine) -> None:
        store.load_kev(engine, SYNTHETIC_KEV)
        smaller = {**SYNTHETIC_KEV, "vulnerabilities": SYNTHETIC_KEV["vulnerabilities"][:1]}
        result = store.load_kev(engine, smaller)
        with Session(engine) as session:
            assert [k.cve_id for k in session.execute(select(Kev)).scalars()] == ["CVE-2099-6002"]
            state = session.get(RiskSyncState, "kev")
        assert result.rows == 1 and state is not None and state.as_of == "2026-10-13"

    def test_loading_epss_replaces_only_the_asked_ids(self, engine: Engine) -> None:
        store.load_epss(engine, SYNTHETIC_EPSS, ["CVE-2099-6001", "CVE-2099-6002"])
        store.load_epss(
            engine,
            [{"cve": "CVE-2099-6001", "epss": "0.7", "percentile": "0.95", "date": "2026-10-15"}],
            ["CVE-2099-6001"],
        )
        with Session(engine) as session:
            rows = {e.cve_id: e for e in session.execute(select(Epss)).scalars()}
        assert rows["CVE-2099-6001"].score == 0.7 and rows["CVE-2099-6002"].score == 0.01


# --------------------------------------------------------------------------- clients and snapshots


def kev_transport(calls: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=SYNTHETIC_KEV)

    return httpx.MockTransport(handler)


def epss_transport(calls: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        asked = request.url.params["cve"].split(",")
        data = [r for r in SYNTHETIC_EPSS if r["cve"] in asked]
        return httpx.Response(200, json={"status": "OK", "data": data})

    return httpx.MockTransport(handler)


class TestClients:
    def test_kev_goes_only_to_cisa(self) -> None:
        calls: list[httpx.Request] = []
        client = KevClient(transport=kev_transport(calls), sleep=lambda _s: None)
        assert client.fetch_catalog()["count"] == 3
        assert [r.url.host for r in calls] == ["www.cisa.gov"]
        assert str(calls[0].url).startswith("https://www.cisa.gov/sites/default/files/feeds/")

    def test_kev_rejects_a_body_that_is_not_a_catalog(self) -> None:
        transport = httpx.MockTransport(lambda _r: httpx.Response(200, json={"hello": 1}))
        with pytest.raises(KevError):
            KevClient(transport=transport, max_retries=0, sleep=lambda _s: None).fetch_catalog()

    def test_epss_batches_valid_ids_and_goes_only_to_first(self) -> None:
        calls: list[httpx.Request] = []
        client = EpssClient(transport=epss_transport(calls), sleep=lambda _s: None)
        ids = [f"CVE-2099-{n:04d}" for n in range(BATCH * 2 + 5)] + ["bad id", "../etc"]
        client.fetch(ids)
        assert len(calls) == 3
        assert {r.url.host for r in calls} == {"api.first.org"}
        asked = [c for r in calls for c in r.url.params["cve"].split(",")]
        assert len(asked) == BATCH * 2 + 5 and all(c.startswith("CVE-2099-") for c in asked)

    def test_epss_failure_is_an_error_not_a_crash(self) -> None:
        transport = httpx.MockTransport(lambda _r: httpx.Response(500))
        with pytest.raises(EpssError):
            EpssClient(transport=transport, max_retries=0, sleep=lambda _s: None).fetch(
                ["CVE-2099-0001"]
            )

    def test_sync_saves_snapshots_that_load_offline(self, engine: Engine, tmp_path: Path) -> None:
        from app.agent.store import create_finding  # noqa: F401  (keeps imports honest in this block)
        from tests.agent_support import load_synthetic_nvd

        load_synthetic_nvd(engine)
        results = store.sync_risk(
            engine,
            KevClient(transport=kev_transport([]), sleep=lambda _s: None),
            EpssClient(transport=epss_transport([]), sleep=lambda _s: None),
            snapshot_dir=tmp_path,
        )
        assert [r.source for r in results] == ["kev", "epss"]
        assert (tmp_path / "kev.json").is_file() and (tmp_path / "epss.json").is_file()
        fresh = create_db_engine(f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}")
        init_db(fresh)
        offline = store.load_risk_snapshots(fresh, tmp_path)
        assert [(r.source, r.origin) for r in offline] == [
            ("kev", "snapshot"),
            ("epss", "snapshot"),
        ]
        assert risk_for(fresh, "CVE-2099-6002")["kev"]["status"] == "listed"
        fresh.dispose()

    def test_the_cli_knows_the_new_commands(self) -> None:
        parser = build_parser()
        assert parser.parse_args(["sync-risk", "--save-snapshot"]).command == "sync-risk"
        assert parser.parse_args(["load-risk-snapshot"]).command == "load-risk-snapshot"


# --------------------------------------------------------------------------- lookup semantics


class TestRiskLookup:
    def test_nothing_loaded_means_no_data_not_safe_and_not_zero(self, engine: Engine) -> None:
        got = risk_for(engine, "CVE-2099-6001")
        assert got == no_data()
        assert got["kev"]["status"] == "no_data" and got["epss"]["status"] == "no_data"
        assert "score" not in got["epss"] and "percentile" not in got["epss"]

    def test_listed_not_listed_and_scored(self, engine: Engine) -> None:
        store.load_kev(engine, SYNTHETIC_KEV)
        store.load_epss(engine, SYNTHETIC_EPSS, ["CVE-2099-6001", "CVE-2099-6002"])
        listed = risk_for(engine, "cve-2099-6002")
        assert listed["kev"]["status"] == "listed" and listed["kev"]["ransomware"] == "Known"
        assert listed["kev"]["date_added"] == "2026-10-01"
        absent = risk_for(engine, "CVE-2099-6001")
        assert absent["kev"]["status"] == "not_listed"
        assert absent["kev"]["text"] == "not in the CISA KEV catalog as of 2026-10-13"
        assert "exploited" not in absent["kev"]["text"] and "safe" not in absent["kev"]["text"]
        assert absent["epss"]["status"] == "scored" and absent["epss"]["percentile"] == 0.9
        assert absent["epss"]["score_date"] == "2026-10-14"

    def test_a_cve_without_an_epss_row_is_a_tombstone(self, engine: Engine) -> None:
        store.load_kev(engine, SYNTHETIC_KEV)
        store.load_epss(engine, SYNTHETIC_EPSS, ["CVE-2099-6001"])
        assert risk_for(engine, "CVE-2099-6999")["epss"] == {
            "status": "no_data",
            "text": "no EPSS data",
        }


# --------------------------------------------------------------------------- ordering


def card(cve: str, *, kev: bool, percentile: float | None, cvss: float | None) -> dict[str, Any]:
    return {
        "cve_id": cve,
        "cvss_v3_score": cvss,
        "risk": {
            "kev": {"status": "listed" if kev else "not_listed"},
            "epss": {"status": "scored", "percentile": percentile}
            if percentile is not None
            else {"status": "no_data"},
        },
    }


class TestOrdering:
    def test_kev_first_then_epss_percentile_then_cvss_then_id(self) -> None:
        cards = [
            card("CVE-2099-0005", kev=False, percentile=0.99, cvss=9.8),
            card("CVE-2099-0004", kev=True, percentile=0.10, cvss=5.0),
            card("CVE-2099-0003", kev=True, percentile=0.80, cvss=4.0),
            card("CVE-2099-0002", kev=False, percentile=0.99, cvss=9.9),
            card("CVE-2099-0001", kev=False, percentile=None, cvss=10.0),
            card("CVE-2099-0000", kev=False, percentile=None, cvss=None),
        ]
        order = [c["cve_id"] for c in rank_by_risk(cards)]
        assert order == [
            "CVE-2099-0003",  # KEV, higher EPSS
            "CVE-2099-0004",  # KEV, lower EPSS
            "CVE-2099-0002",  # same percentile as 0005, higher CVSS
            "CVE-2099-0005",
            "CVE-2099-0001",  # no EPSS data sorts after any score, even with CVSS 10
            "CVE-2099-0000",
        ]

    def test_a_missing_percentile_is_never_ranked_as_zero(self) -> None:
        low = card("CVE-2099-0001", kev=False, percentile=0.0, cvss=1.0)
        none = card("CVE-2099-0002", kev=False, percentile=None, cvss=10.0)
        assert risk_sort_key(low) < risk_sort_key(none)

    def test_the_order_is_deterministic_and_total(self) -> None:
        cards = [
            card(f"CVE-2099-{n:04d}", kev=n % 3 == 0, percentile=(n % 5) / 5, cvss=n % 10)
            for n in range(60)
        ]
        assert rank_by_risk(cards) == rank_by_risk(list(reversed(cards)))

    def test_the_shared_golden_vectors(self) -> None:
        data = json.loads(GOLDEN.read_text(encoding="utf-8"))
        assert [c["cve_id"] for c in rank_by_risk(data["cards"])] == data["expected_order"]


# --------------------------------------------------------------------------- never changes a verdict


class TestDisplayOnly:
    async def test_the_set_of_cves_is_identical_with_and_without_risk_data(
        self,
        nvd: Any,
        settings: Any,  # noqa: F811
    ) -> None:
        bare, bare_rec, _ = await run_agent(nvd, settings, target="T1")
        store.load_kev(nvd, SYNTHETIC_KEV)
        store.load_epss(nvd, SYNTHETIC_EPSS, ["CVE-2099-6001", "CVE-2099-6002"])
        rich, rich_rec, _ = await run_agent(nvd, settings, target="T1")
        assert {f.cve_id for f in bare.findings} == {f.cve_id for f in rich.findings} != set()
        cards = {c["cve_id"]: c for c in rich_rec.of(agent_loop.MessageType.REVIEW_CARD)}
        assert cards["CVE-2099-6002"]["risk"]["kev"]["status"] == "listed"
        assert cards["CVE-2099-6001"]["risk"]["kev"]["status"] == "not_listed"
        assert all(
            c["risk"]["kev"]["status"] == "no_data"
            for c in bare_rec.of(agent_loop.MessageType.REVIEW_CARD)
        )
        assert "exploited in real attacks" in cards["CVE-2099-6001"]["risk_explainers"]["kev"]

    async def test_breaking_the_risk_lookup_does_not_change_the_findings(
        self,
        nvd: Any,
        settings: Any,
        monkeypatch: pytest.MonkeyPatch,  # noqa: F811
    ) -> None:
        normal, _, _ = await run_agent(nvd, settings, target="T1")

        def boom(*_a: Any, **_k: Any) -> Any:
            raise RuntimeError("risk store unavailable")

        monkeypatch.setattr(agent_loop, "risk_for", boom)
        broken, rec, _ = await run_agent(nvd, settings, target="T1")
        assert {f.cve_id for f in broken.findings} == {f.cve_id for f in normal.findings}
        assert rec.of(agent_loop.MessageType.REVIEW_CARD)[0]["risk"]["epss"]["status"] == "no_data"

    def test_no_verdict_making_module_imports_the_risk_code(self) -> None:
        app = Path(risk_lookup.__file__).resolve().parents[1]
        for name in (
            "grounding/cpe_matcher.py",
            "grounding/nvd_lookup.py",
            "grounding/gate.py",
            "grounding/versions.py",
            "grounding/fixed_in.py",
        ):
            tree = ast.parse((app / name).read_text(encoding="utf-8"))
            imported = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {
                a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
            }
            assert not any(m.startswith("app.risk") for m in imported), name
        for path in (app / "tools").glob("*.py"):
            assert "app.risk" not in path.read_text(encoding="utf-8"), path.name

    def test_the_risk_modules_import_no_matcher_or_gate(self) -> None:
        for path in Path(risk_lookup.__file__).parent.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for forbidden in ("cpe_matcher", "nvd_lookup", "grounding.gate", "app.tools"):
                assert forbidden not in text, (path.name, forbidden)


# --------------------------------------------------------------------------- export


class TestExport:
    def test_advisory_has_risk_fields_and_honest_wording(self, client: Any, engine: Engine) -> None:
        from app.agent.store import create_finding
        from app.db import create_audit_session
        from app.models import FINDING_APPROVED, utcnow

        eng = client.app.state.engine
        store.load_kev(eng, SYNTHETIC_KEV)
        evidence = [
            {"kind": "nvd_rule", "detail": "x"},
            {"kind": "risk", **risk_for(eng, "CVE-2099-6001")},
        ]
        create_finding(
            eng,
            session_id=create_audit_session(eng, "default").id,
            project_id="default",
            title="t",
            technology="Acme",
            version="1",
            cve_id="CVE-2099-6001",
            severity="high",
            confidence=0.8,
            evidence=evidence,
            status=FINDING_APPROVED,
            reviewed_at=utcnow(),
        )
        advisory = client.get("/api/projects/default/export").json()["advisories"][0]
        assert advisory["risk"]["kev"]["status"] == "not_listed"
        assert advisory["risk"]["epss"]["status"] == "no_data"
        assert "not low risk" in advisory["risk"]["note"]
        text = client.get("/api/projects/default/export?format=markdown").text
        assert (
            "not in the CISA KEV catalog as of 2026-10-13" in text
            and "EPSS:** no EPSS data" in text
        )

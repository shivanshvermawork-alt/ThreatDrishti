"""Schema, ingestion, snapshots, sync orchestration and the CLI - all offline, synthetic data."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.orm import Session

from app.clients.nvd_client import NvdClientError
from app.db import create_db_engine, init_db
from app.models import CpeMatch, Cve, NvdSyncState
from app.nvd import cli
from app.nvd.ingest import extract_cvss_v3, ingest_pages, parse_nvd_datetime
from app.nvd.products import DEFAULT_PRODUCTS, parse_product_token
from app.nvd.snapshot import SnapshotError, read_snapshot, write_snapshot
from app.nvd.sync import load_snapshots, sync_products
from tests.nvd_fixtures import cpe, cpe_match, cvss, page, sample_page, vulnerability


def rows(engine: Engine, model: Any) -> list[Any]:
    with Session(engine) as session:
        return list(session.execute(select(model)).scalars())


def ingest_sample(engine: Engine) -> None:
    ingest_pages(engine, [sample_page()], vendor="acme", product="widget_server", source="api")


class TestSchema:
    def test_init_db_is_idempotent_and_creates_nvd_tables(self, engine: Engine) -> None:
        init_db(engine)
        init_db(engine)
        assert {"cve", "cpe_match", "nvd_sync_state"} <= set(inspect(engine).get_table_names())

    def test_vendor_product_index_exists(self, engine: Engine) -> None:
        indexes = {
            ix["name"]: ix["column_names"] for ix in inspect(engine).get_indexes("cpe_match")
        }
        assert indexes["ix_cpe_match_vendor_product"] == ["vendor", "product"]

    def test_lookup_by_vendor_and_product_uses_the_index(self, engine: Engine) -> None:
        with engine.connect() as conn:
            plan = conn.execute(
                text(
                    "EXPLAIN QUERY PLAN SELECT cve_id FROM cpe_match "
                    "WHERE vendor = 'apache' AND product = 'http_server'"
                )
            ).fetchall()
        assert any("ix_cpe_match_vendor_product" in str(row) for row in plan)

    def test_existing_database_gains_the_tables_without_losing_data(self, tmp_path: Path) -> None:
        url = f"sqlite:///{(tmp_path / 'old.db').as_posix()}"
        eng = create_db_engine(url)
        init_db(eng)
        with eng.begin() as conn:
            conn.execute(text("DROP TABLE cpe_match"))
            conn.execute(text("DROP TABLE nvd_sync_state"))
            conn.execute(text("DROP TABLE cve"))
        init_db(eng)
        assert "cpe_match" in inspect(eng).get_table_names()
        eng.dispose()


class TestIngest:
    def test_cve_fields(self, engine: Engine) -> None:
        ingest_sample(engine)
        by_id = {c.id: c for c in rows(engine, Cve)}
        assert set(by_id) == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0004"}
        first = by_id["CVE-2099-0001"]
        assert first.description == "Synthetic test record."  # English entry, not the first one
        assert first.published == datetime(2099, 1, 2, 3, 4, 5, 678000, tzinfo=UTC)
        assert first.vuln_status == "Analyzed"
        assert first.references_json[0]["url"] == "https://example.invalid/advisory"

    def test_cvss_prefers_v31_primary(self, engine: Engine) -> None:
        ingest_sample(engine)
        first = next(c for c in rows(engine, Cve) if c.id == "CVE-2099-0001")
        assert (first.cvss_v3_score, first.cvss_v3_severity) == (7.5, "HIGH")
        assert first.cvss_v3_vector is not None and first.cvss_v3_vector.startswith("CVSS:3.1/")

    def test_cvss_falls_back_to_v30_and_to_none(self, engine: Engine) -> None:
        ingest_sample(engine)
        by_id = {c.id: c for c in rows(engine, Cve)}
        assert by_id["CVE-2099-0002"].cvss_v3_score == 9.8
        assert by_id["CVE-2099-0003"].cvss_v3_score is None
        assert by_id["CVE-2099-0003"].cvss_v3_severity is None

    def test_match_rows_keep_ranges_and_vulnerable_flag(self, engine: Engine) -> None:
        ingest_sample(engine)
        matches = [m for m in rows(engine, CpeMatch) if m.cve_id == "CVE-2099-0001"]
        ranged = next(m for m in matches if m.version == "*")
        assert (ranged.vendor, ranged.product) == ("acme", "widget_server")
        assert ranged.version_start_including == "2.4.49"
        assert ranged.version_end_including == "2.4.50"
        assert ranged.version_start_excluding is None
        assert ranged.vulnerable is True
        exact = next(m for m in matches if m.version == "1.0")
        assert exact.version_end_including is None

    def test_configuration_tree_is_preserved(self, engine: Engine) -> None:
        ingest_sample(engine)
        and_rows = sorted(
            (m for m in rows(engine, CpeMatch) if m.cve_id == "CVE-2099-0002"),
            key=lambda m: m.node_index,
        )
        assert [(m.config_operator, m.node_index, m.vulnerable) for m in and_rows] == [
            ("AND", 0, True),
            ("AND", 1, False),
        ]
        assert and_rows[1].vendor == "acme" and and_rows[1].product == "widget_os"

    def test_unparseable_criteria_are_skipped_and_counted(self, engine: Engine) -> None:
        result = ingest_pages(
            engine, [sample_page()], vendor="acme", product="widget_server", source="api"
        )
        assert result.skipped_matches == 1
        assert all(m.criteria != "not-a-cpe" for m in rows(engine, CpeMatch))

    def test_reingest_is_idempotent(self, engine: Engine) -> None:
        ingest_sample(engine)
        before = (len(rows(engine, Cve)), len(rows(engine, CpeMatch)))
        ingest_sample(engine)
        assert (len(rows(engine, Cve)), len(rows(engine, CpeMatch))) == before

    def test_changed_record_replaces_its_old_rows(self, engine: Engine) -> None:
        ingest_sample(engine)
        changed = page(
            [
                vulnerability(
                    "CVE-2099-0001",
                    nodes=[
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                cpe_match(cpe("acme", "widget_server"), versionEndExcluding="2.0")
                            ],
                        }
                    ],
                    description="Updated.",
                )
            ]
        )
        ingest_pages(engine, [changed], vendor="acme", product="widget_server", source="api")
        matches = [m for m in rows(engine, CpeMatch) if m.cve_id == "CVE-2099-0001"]
        assert len(matches) == 1 and matches[0].version_end_excluding == "2.0"
        assert (
            next(c for c in rows(engine, Cve) if c.id == "CVE-2099-0001").description == "Updated."
        )

    def test_cves_no_longer_returned_lose_their_rows_for_that_product(self, engine: Engine) -> None:
        ingest_sample(engine)
        only_one = page(
            [
                vulnerability(
                    "CVE-2099-0001",
                    nodes=[
                        {
                            "operator": "OR",
                            "cpeMatch": [cpe_match(cpe("acme", "widget_server", "1.0"))],
                        }
                    ],
                )
            ]
        )
        result = ingest_pages(
            engine, [only_one], vendor="acme", product="widget_server", source="api"
        )
        remaining = {m.cve_id for m in rows(engine, CpeMatch) if m.product == "widget_server"}
        assert remaining == {"CVE-2099-0001"}  # CVE-2099-0004's widget_server row was removed
        assert result.removed_stale == 1
        # The AND CVE belongs to another product and is untouched.
        assert any(m.cve_id == "CVE-2099-0002" for m in rows(engine, CpeMatch))

    def test_sync_state_records_source_and_time(self, engine: Engine) -> None:
        stamp = datetime(2099, 5, 6, 7, 8, 9, tzinfo=UTC)
        ingest_pages(
            engine,
            [sample_page()],
            vendor="acme",
            product="widget_server",
            source="snapshot",
            synced_at=stamp,
        )
        (state,) = rows(engine, NvdSyncState)
        assert (state.vendor, state.product, state.source) == ("acme", "widget_server", "snapshot")
        assert state.synced_at == stamp
        assert state.cve_count == 4 and state.match_count == 3

    @pytest.mark.parametrize(
        "garbage",
        [
            {},
            {"vulnerabilities": None},
            {"vulnerabilities": [None, 1, "x", {"cve": None}, {"cve": {"id": 5}}]},
            {"vulnerabilities": [{"cve": {"id": "CVE-2099-9", "configurations": "oops"}}]},
            {
                "vulnerabilities": [
                    {"cve": {"id": "CVE-2099-8", "configurations": [None, {"nodes": [5, {}]}]}}
                ]
            },
        ],
    )
    def test_garbage_pages_never_raise(self, engine: Engine, garbage: dict[str, Any]) -> None:
        ingest_pages(engine, [garbage], vendor="acme", product="widget", source="api")

    def test_parse_nvd_datetime(self) -> None:
        assert parse_nvd_datetime("2021-12-10T10:15:09.143") == datetime(
            2021, 12, 10, 10, 15, 9, 143000, tzinfo=UTC
        )
        assert parse_nvd_datetime("nonsense") is None
        assert parse_nvd_datetime(None) is None

    def test_extract_cvss_ignores_other_versions(self) -> None:
        cve = {"metrics": {"cvssMetricV40": [cvss("4.0", 9.0, "CRITICAL")]}}
        assert extract_cvss_v3(cve) == (None, None, None)


class TestSnapshots:
    def test_round_trip(self, tmp_path: Path) -> None:
        stamp = datetime(2099, 1, 1, tzinfo=UTC)
        write_snapshot(tmp_path, "acme", "widget_server", [sample_page()], stamp)
        snap = read_snapshot(tmp_path / "acme__widget_server.json")
        assert (snap.vendor, snap.product, snap.fetched_at) == ("acme", "widget_server", stamp)
        assert snap.pages == [sample_page()]

    def test_raw_api_response_is_accepted(self, tmp_path: Path) -> None:
        path = tmp_path / "acme__widget_server.json"
        path.write_text(json.dumps(sample_page()), encoding="utf-8")
        snap = read_snapshot(path)
        assert len(snap.pages) == 1

    @pytest.mark.parametrize(
        ("name", "content"),
        [
            ("noseparator.json", "{}"),
            ("acme__widget.json", "not json"),
            ("acme__widget.json", "[]"),
            ("acme__widget.json", '{"hello": 1}'),
            ("acme__widget.json", '{"pages": [], "snapshot_version": 99}'),
            (
                "acme__widget.json",
                '{"pages": [], "snapshot_version": 1, "vendor": "other", "product": "widget",'
                ' "fetched_at": "2099-01-01T00:00:00+00:00"}',
            ),
            (
                "acme__widget.json",
                '{"pages": [], "snapshot_version": 1, "vendor": "acme", "product": "widget",'
                ' "fetched_at": "yesterday"}',
            ),
        ],
    )
    def test_bad_files_raise_snapshot_error(self, tmp_path: Path, name: str, content: str) -> None:
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
        with pytest.raises(SnapshotError):
            read_snapshot(path)

    def test_unsafe_names_cannot_be_written(self, tmp_path: Path) -> None:
        with pytest.raises(SnapshotError):
            write_snapshot(tmp_path, "../x", "y", [], datetime.now(UTC))

    def test_load_snapshots_ingests_and_reports_bad_files(
        self, engine: Engine, tmp_path: Path
    ) -> None:
        write_snapshot(tmp_path, "acme", "widget_server", [sample_page()], datetime.now(UTC))
        (tmp_path / "broken__thing.json").write_text("nope", encoding="utf-8")
        log: list[str] = []
        results = load_snapshots(engine, tmp_path, log=log.append)
        ok = {(r.vendor, r.product): r.ok for r in results}
        assert ok == {("acme", "widget_server"): True, ("broken", "thing"): False}
        assert len(rows(engine, Cve)) == 4

    def test_empty_directory_is_reported(self, engine: Engine, tmp_path: Path) -> None:
        log: list[str] = []
        assert load_snapshots(engine, tmp_path, log=log.append) == []
        assert "no snapshot files" in log[0]


class FakeSource:
    """Stands in for NvdClient: serves canned pages, or fails for chosen products."""

    def __init__(self, fail: set[str] | None = None) -> None:
        self.fail = fail or set()
        self.requested: list[tuple[str, str]] = []

    def fetch_product_pages(self, vendor: str, product: str) -> Iterator[dict[str, Any]]:
        self.requested.append((vendor, product))
        if product in self.fail:
            raise NvdClientError("boom")
        yield sample_page() if product == "widget_server" else page([], total=0)


class TestSync:
    def test_one_failure_does_not_abort_the_rest(self, engine: Engine) -> None:
        source = FakeSource(fail={"bad"})
        results = sync_products(
            engine,
            source,
            [("acme", "bad"), ("acme", "widget_server"), ("acme", "empty")],
            log=lambda _m: None,
        )
        assert [(r.product, r.ok) for r in results] == [
            ("bad", False),
            ("widget_server", True),
            ("empty", True),
        ]
        assert "boom" in (results[0].note or "")
        assert "no CVEs found" in (results[2].note or "")  # likely a wrong vendor/product token
        assert len(rows(engine, Cve)) == 4

    def test_save_snapshot_then_reload_offline(self, engine: Engine, tmp_path: Path) -> None:
        sync_products(
            engine,
            FakeSource(),
            [("acme", "widget_server")],
            snapshot_dir=tmp_path,
            log=lambda _m: None,
        )
        assert (tmp_path / "acme__widget_server.json").exists()
        fresh = create_db_engine(f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}")
        init_db(fresh)
        load_snapshots(fresh, tmp_path, log=lambda _m: None)
        assert len(rows(fresh, Cve)) == 4
        fresh.dispose()

    def test_failed_fetch_leaves_previous_data_untouched(self, engine: Engine) -> None:
        sync_products(engine, FakeSource(), [("acme", "widget_server")], log=lambda _m: None)
        before = len(rows(engine, CpeMatch))
        sync_products(
            engine,
            FakeSource(fail={"widget_server"}),
            [("acme", "widget_server")],
            log=lambda _m: None,
        )
        assert len(rows(engine, CpeMatch)) == before


class TestProductsAndCli:
    def test_defaults_cover_the_benchmark_and_the_extras(self) -> None:
        pairs = {(v, p) for v, p, _ in DEFAULT_PRODUCTS}
        for expected in [
            ("apache", "http_server"),
            ("apache", "tomcat"),
            ("apache", "log4j"),
            ("php", "php"),
            ("openssl", "openssl"),
            ("jenkins", "jenkins"),
            ("wordpress", "wordpress"),
            ("jquery", "jquery"),
        ]:
            assert expected in pairs
        assert len(pairs) == len(DEFAULT_PRODUCTS)

    @pytest.mark.parametrize("bad", ["apache", "a:b:c", ":x", "x:", "A B:c", "../x:y", "a:b;c"])
    def test_bad_product_tokens(self, bad: str) -> None:
        with pytest.raises(ValueError, match="bad product"):
            parse_product_token(bad)

    def test_token_is_lowercased(self) -> None:
        assert parse_product_token("Apache:HTTP_Server") == ("apache", "http_server")

    @pytest.fixture
    def db_url(self, tmp_path: Path) -> str:
        return f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"

    def test_status_on_empty_database(
        self, db_url: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert cli.main(["--db", db_url, "status"]) == 0
        assert "nothing synced yet" in capsys.readouterr().out

    def test_load_snapshot_then_status(
        self, db_url: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        snaps = tmp_path / "snaps"
        write_snapshot(snaps, "acme", "widget_server", [sample_page()], datetime.now(UTC))
        assert cli.main(["--db", db_url, "load-snapshot", "--snapshot-dir", str(snaps)]) == 0
        assert cli.main(["--db", db_url, "status"]) == 0
        out = capsys.readouterr().out
        assert "acme:widget_server" in out and "snapshot" in out

    def test_load_snapshot_with_nothing_to_load_fails(self, db_url: str, tmp_path: Path) -> None:
        assert cli.main(["--db", db_url, "load-snapshot", "--snapshot-dir", str(tmp_path)]) == 1

    def test_sync_rejects_bad_product_before_any_network(
        self, db_url: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert cli.main(["--db", db_url, "sync", "--products", "nonsense"]) == 2
        assert "bad product" in capsys.readouterr().err

    def test_list_defaults(self, db_url: str, capsys: pytest.CaptureFixture[str]) -> None:
        assert cli.main(["--db", db_url, "sync", "--list-defaults"]) == 0
        assert "apache:http_server" in capsys.readouterr().out

    def test_sync_uses_the_client_with_the_configured_key(
        self,
        db_url: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        keys: list[str | None] = []

        class StubClient(FakeSource):
            def __init__(self, api_key: str | None = None) -> None:
                super().__init__()
                keys.append(api_key)

            def __enter__(self) -> StubClient:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

        monkeypatch.setenv("NVD_API_KEY", "key-from-env-0123456789")
        cli.get_settings.cache_clear()
        monkeypatch.setattr(cli, "NvdClient", StubClient)
        try:
            code = cli.main(
                [
                    "--db", db_url, "sync", "--products", "acme:widget_server",
                    "--save-snapshot", "--snapshot-dir", str(tmp_path / "s"),
                ]
            )  # fmt: skip
        finally:
            cli.get_settings.cache_clear()
        out = capsys.readouterr()
        assert code == 0
        assert keys == ["key-from-env-0123456789"]
        assert "key-from-env" not in out.out + out.err  # the key is never printed
        assert (tmp_path / "s" / "acme__widget_server.json").exists()

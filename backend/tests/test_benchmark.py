"""Phase 6: the benchmark harness (oracle, metrics, loopback telemetry stand-in, runner, report).

None of this needs Docker or the real NVD snapshot: the oracle is tested on small raw NVD files
written here, and the runner end to end on the SYNTHETIC ``CVE-2099-*`` data against the real
fixtures. Docker-dependent checks skip with a message that says why.
"""

from __future__ import annotations

import ast
import copy
import http.server
import json
import re
import sys
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
EVALUATION = REPO / "evaluation"
sys.path.insert(0, str(EVALUATION))

import run_benchmark  # noqa: E402
from benchmark import docker_ctl, metrics, oracle, report, runner, telemetry_sim  # noqa: E402

from app.nvd.snapshot import write_snapshot  # noqa: E402
from app.schemas import TelemetryPayload  # noqa: E402
from tests.agent_support import EXPECTED_SYNTHETIC, _cve  # noqa: E402
from tests.nvd_fixtures import cpe, cpe_match, page, vulnerability  # noqa: E402

FETCHED = datetime(2026, 10, 14, 9, 0, tzinfo=UTC)


# --------------------------------------------------------------------------- the oracle


def write_raw(directory: Path, vendor: str, product: str, vulns: list[dict[str, Any]]) -> None:
    write_snapshot(directory, vendor, product, [page(vulns)], FETCHED)


def vuln_with(cve_id: str, nodes: list[dict[str, Any]], status: str = "Analyzed") -> dict[str, Any]:
    record = vulnerability(cve_id, nodes=nodes)
    record["cve"]["vulnStatus"] = status
    return record


def node(*matches: dict[str, Any], negate: bool = False) -> dict[str, Any]:
    return {"operator": "OR", "negate": negate, "cpeMatch": list(matches)}


class TestOracle:
    def test_exact_range_and_bounds(self, tmp_path: Path) -> None:
        write_raw(
            tmp_path,
            "acme",
            "web",
            [
                vuln_with("CVE-2099-0001", [node(cpe_match(cpe("acme", "web", "2.4.49")))]),
                vuln_with(
                    "CVE-2099-0002",
                    [
                        node(
                            cpe_match(
                                cpe("acme", "web"),
                                versionStartIncluding="2.4.0",
                                versionEndExcluding="2.4.50",
                            )
                        )
                    ],
                ),
                vuln_with(
                    "CVE-2099-0003",
                    [node(cpe_match(cpe("acme", "web"), versionEndExcluding="2.4.49"))],
                ),
                vuln_with(
                    "CVE-2099-0004",
                    [node(cpe_match(cpe("acme", "web"), versionStartExcluding="2.4.49"))],
                ),
                vuln_with(
                    "CVE-2099-0005",
                    [node(cpe_match(cpe("acme", "web"), versionEndIncluding="2.4.49"))],
                ),
                vuln_with("CVE-2099-0006", [node(cpe_match(cpe("acme", "web", "2.4.50")))]),
                vuln_with("CVE-2099-0007", [node(cpe_match(cpe("acme", "web", "2.4.490")))]),
            ],
        )
        result = oracle.affected_cves(tmp_path, "acme", "web", "2.4.49")
        assert result.affected == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0005"}
        assert result.unhandled == set()
        assert result.cves_seen == 7

    def test_trailing_zeros_do_not_matter(self, tmp_path: Path) -> None:
        write_raw(
            tmp_path,
            "acme",
            "web",
            [vuln_with("CVE-2099-0001", [node(cpe_match(cpe("acme", "web", "2.4")))])],
        )
        assert oracle.affected_cves(tmp_path, "acme", "web", "2.4.0").affected == {"CVE-2099-0001"}

    def test_rejected_negated_and_non_vulnerable_entries_never_count(self, tmp_path: Path) -> None:
        write_raw(
            tmp_path,
            "acme",
            "web",
            [
                vuln_with(
                    "CVE-2099-0001",
                    [node(cpe_match(cpe("acme", "web", "1.0.0")))],
                    status="Rejected",
                ),
                vuln_with(
                    "CVE-2099-0002", [node(cpe_match(cpe("acme", "web", "1.0.0")), negate=True)]
                ),
                vuln_with(
                    "CVE-2099-0003",
                    [node(cpe_match(cpe("acme", "web", "1.0.0"), vulnerable=False))],
                ),
            ],
        )
        assert oracle.affected_cves(tmp_path, "acme", "web", "1.0.0").affected == set()

    def test_only_the_exact_vendor_and_product_count(self, tmp_path: Path) -> None:
        write_raw(
            tmp_path,
            "acme",
            "web",
            [
                vuln_with("CVE-2099-0001", [node(cpe_match(cpe("acme", "webserver", "1.0.0")))]),
                vuln_with("CVE-2099-0002", [node(cpe_match(cpe("other", "web", "1.0.0")))]),
                vuln_with("CVE-2099-0003", [node(cpe_match(cpe("acme", "web", "1.0.0")))]),
            ],
        )
        assert oracle.affected_cves(tmp_path, "acme", "web", "1.0.0").affected == {"CVE-2099-0003"}

    def test_non_numeric_rules_are_reported_not_guessed(self, tmp_path: Path) -> None:
        write_raw(
            tmp_path,
            "acme",
            "web",
            [
                vuln_with(
                    "CVE-2099-0001",
                    [node(cpe_match(cpe("acme", "web"), versionEndExcluding="9.0.35-3.39.1"))],
                ),
                vuln_with("CVE-2099-0002", [node(cpe_match(cpe("acme", "web", "1.0.1f")))]),
                vuln_with("CVE-2099-0003", [node(cpe_match(cpe("acme", "web", "1.*")))]),
                # one covering rule and one the oracle cannot judge: the CVE counts as affected
                vuln_with(
                    "CVE-2099-0004",
                    [
                        node(
                            cpe_match(cpe("acme", "web", "2.0.0")),
                            cpe_match(cpe("acme", "web", "3.0-beta")),
                        )
                    ],
                ),
            ],
        )
        result = oracle.affected_cves(tmp_path, "acme", "web", "2.0.0")
        assert result.affected == {"CVE-2099-0004"}
        assert result.unhandled == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"}

    def test_refuses_what_it_cannot_do(self, tmp_path: Path) -> None:
        write_raw(tmp_path, "acme", "web", [])
        with pytest.raises(oracle.OracleError):
            oracle.affected_cves(tmp_path, "acme", "missing", "1.0.0")
        with pytest.raises(oracle.OracleError):
            oracle.affected_cves(tmp_path, "acme", "web", "1.0.1f")
        (tmp_path / "acme__broken.json").write_text("{not json", encoding="utf-8")
        with pytest.raises(oracle.OracleError):
            oracle.affected_cves(tmp_path, "acme", "broken", "1.0.0")

    def test_the_oracle_imports_nothing_from_the_system_under_test(self) -> None:
        tree = ast.parse((EVALUATION / "benchmark" / "oracle.py").read_text(encoding="utf-8"))
        imported = {
            alias.name.split(".")[0]
            for n in ast.walk(tree)
            if isinstance(n, ast.Import)
            for alias in n.names
        } | {
            (n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
        }
        assert imported <= {"__future__", "json", "re", "dataclasses", "pathlib", "typing"}, (
            imported
        )


# --------------------------------------------------------------------------- metrics


class TestMetrics:
    def test_prf_has_no_invented_values(self) -> None:
        assert metrics.prf(0, 0, 0) == {"precision": None, "recall": None, "f1": None}
        assert metrics.prf(0, 3, 0) == {"precision": 0.0, "recall": None, "f1": None}
        assert metrics.prf(0, 0, 3) == {"precision": None, "recall": 0.0, "f1": None}
        assert metrics.prf(0, 2, 2) == {"precision": 0.0, "recall": 0.0, "f1": 0.0}
        assert metrics.prf(3, 1, 1) == {"precision": 0.75, "recall": 0.75, "f1": 0.75}

    def test_score_sets_splits_false_positives(self) -> None:
        score = metrics.score_sets(
            {"A", "B", "C", "X"}, {"A", "B", "D"}, unverifiable={"X"}, conditional={"A", "X"}
        )
        assert (score["tp"], score["fp"], score["fn"]) == (2, 2, 1)
        assert (score["fp_unverifiable"], score["fp_refuted"]) == (1, 1)
        assert score["false_negative_ids"] == ["D"]
        assert score["conditional_ids"] == ["A", "X"]
        assert score["precision"] == 0.5 and score["recall"] == pytest.approx(2 / 3)

    def test_control_with_no_positives_has_undefined_precision(self) -> None:
        score = metrics.score_sets(set(), set())
        assert score["precision"] is None and score["recall"] is None

    def test_headline_recall(self) -> None:
        result = metrics.headline_recall({"A", "B"}, ["A", "C", "A"])
        assert result == {"named": 2, "found": 1, "missing": ["C"], "recall": 0.5}
        assert metrics.headline_recall({"A"}, [])["recall"] is None

    def test_aggregate_is_micro_averaged(self) -> None:
        def entry(tp: int, fp: int, fn: int, truth: int) -> dict[str, Any]:
            return {
                "score": {
                    "tp": tp, "fp": fp, "fn": fn, "surfaced": tp + fp, "ground_truth": truth,
                    "fp_unverifiable": 0, "fp_refuted": fp, "surfaced_conditional": 0,
                },
                "hallucination": {"not_in_nvd": [], "not_surfaced": []},
                "agent": {"rejected_candidates": 1, "rounds": 2, "tool_calls": 4, "stop_reason": "converged"},
            }  # fmt: skip

        agg = metrics.aggregate(
            {"T1": entry(9, 1, 0, 9), "T2": entry(1, 0, 1, 2), "T5": entry(0, 2, 0, 0)}
        )
        assert (agg["tp"], agg["fp"], agg["fn"]) == (10, 3, 1)
        assert agg["precision"] == pytest.approx(10 / 13)
        assert agg["control_false_positives"] == 2
        assert agg["rounds_total"] == 6 and agg["converged_targets"] == 3

    def test_hallucinations_are_ids_that_nvd_does_not_have(self) -> None:
        known = {"CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"}
        messages: list[tuple[str, dict[str, Any]]] = [
            ("agent_thought", {"round": 1, "text": "I recall CVE-2099-9999 applies here."}),
            (
                "review_card",
                {
                    "cve_id": "CVE-2021-0001",
                    "description": "Similar to CVE-2021-0002 and CVE-2088-0001.",
                },
            ),
            ("agent_thought", {"round": 2, "text": "Also CVE-2021-0003 looks relevant."}),
            (
                "tool_result",
                {"result": {"vulnerability_hints": ["CVE-2077-0001", "CVE-2021-0001"]}},
            ),
            ("telemetry_ack", {"text": "CVE-2066-0001"}),
        ]
        scan = metrics.scan_shown_ids(
            messages,
            known,
            surfaced={"CVE-2021-0001"},
            nvd_descriptions={"CVE-2021-0001": "A flaw. See also CVE-2021-0002 and CVE-2088-0001."},
        )
        assert scan["not_in_nvd"] == ["CVE-2099-9999"]
        assert scan["not_surfaced"] == ["CVE-2021-0003"]
        assert scan["cited_by_nvd_text"] == ["CVE-2021-0002", "CVE-2088-0001"]
        assert scan["tool_result_not_in_nvd"] == ["CVE-2077-0001"]
        assert scan["ids_shown"] == 5  # the telemetry_ack is not something a reviewer reads


# --------------------------------------------------------------------------- the loopback stand-in


class _Target(http.server.BaseHTTPRequestHandler):
    """A tiny fake of the T1 container: Apache-looking headers, a cookie, a page with scripts."""

    seen: list[str] = []

    def version_string(self) -> str:
        return "Apache/2.4.49 (Unix)"  # the default "BaseHTTP/0.6" would be sent as a second Server header

    def send_response(self, code: int, message: str | None = None) -> None:
        # send_response_only skips the automatic Server and Date headers; the test sends its own
        self.send_response_only(code, message)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        type(self).seen.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://example.com/")
            self.end_headers()
            return
        body = (
            b"<html><head><title>It works!</title><meta name='generator' content='WordPress 6.4.2'>"
            b"<script src='/assets/jquery-3.4.1.min.js?ver=3.4.1&token=SECRET'></script>"
            b"<script src='https://cdn.example.com/bootstrap@3.3.7/dist/js/bootstrap.min.js'></script>"
            b"</head><body><h3>Apache Tomcat/9.0.30</h3><footer>Powered by x</footer></body></html>"
        )
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.49 (Unix)")
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "JSESSIONID=cookie-value-1234; Path=/")
        self.send_header("X-Session-Token", "token-value-5678")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:  # silence the test output
        return


@pytest.fixture
def fake_target() -> Iterator[str]:
    _Target.seen = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


class TestTelemetrySimulator:
    @pytest.mark.parametrize(
        "url",
        [
            "http://example.com/",
            "http://10.20.0.11/",
            "http://192.168.1.10:8080/",
            "http://0.0.0.0/",
            "http://localhost.evil.com/",
            "http://127.0.0.1.evil.com/",
            "https://127.0.0.1/",
            "http://user:pw@127.0.0.1/",
            "ftp://127.0.0.1/",
            "http://[2001:db8::1]/",
            "file:///etc/passwd",
        ],
    )
    def test_anything_but_loopback_is_refused_before_a_socket_opens(self, url: str) -> None:
        with pytest.raises(telemetry_sim.SimError):
            telemetry_sim.require_loopback(url)
        with pytest.raises(telemetry_sim.SimError):
            telemetry_sim.fetch(url)

    def test_loopback_hosts_are_accepted(self) -> None:
        for url in ("http://127.0.0.1:18081/", "http://localhost/", "http://[::1]:8080/x"):
            host, port, path = telemetry_sim.require_loopback(url)
            assert host in telemetry_sim.LOOPBACK_HOSTS and port > 0 and path.startswith("/")

    def test_one_get_and_extension_style_telemetry(self, fake_target: str) -> None:
        payload = telemetry_sim.simulate_visit(f"{fake_target}/")
        assert _Target.seen == ["/"], "exactly one request, nothing else was fetched"
        assert payload["headers"] == {"server": "Apache/2.4.49 (Unix)", "content-type": "text/html"}
        assert payload["cookie_names"] == ["JSESSIONID"]
        assert payload["remote_ip"] == "127.0.0.1" and payload["status_code"] == 200
        assert payload["script_urls"] == [
            f"{fake_target}/assets/jquery-3.4.1.min.js?ver=3.4.1",
            "https://cdn.example.com/bootstrap@3.3.7/dist/js/bootstrap.min.js",
        ]
        assert payload["dom_markers"] == [
            "title=It works!",
            "meta[generator]=WordPress 6.4.2",
            "footer=Powered by x",
            "h3=Apache Tomcat/9.0.30",
        ]
        wire = json.dumps(payload)
        for secret in ("cookie-value-1234", "token-value-5678", "SECRET"):
            assert secret not in wire
        TelemetryPayload.model_validate(payload)  # the backend accepts exactly this shape

    def test_redirects_are_not_followed(self, fake_target: str) -> None:
        fetched = telemetry_sim.fetch(f"{fake_target}/redirect")
        assert fetched.status == 302
        assert _Target.seen == ["/redirect"]

    def test_an_unreachable_target_is_an_error_not_a_crash(self) -> None:
        with pytest.raises(telemetry_sim.SimError):
            telemetry_sim.fetch("http://127.0.0.1:9/", timeout=1)

    def test_the_header_allowlist_is_the_extensions_file(self) -> None:
        extension = json.loads(
            (REPO / "extension" / "src" / "shared" / "header-allowlist.json").read_text(
                encoding="utf-8"
            )
        )
        assert telemetry_sim.header_allowlist() == {h.lower() for h in extension["headers"]}


# --------------------------------------------------------------------------- the runner end to end


def synthetic_snapshot(directory: Path) -> None:
    """Raw NVD files for the synthetic CVE-2099-* data the fixture targets are written against."""
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {
        ("apache", "http_server"): [
            _cve("CVE-2099-6001", "apache", "http_server", 9.8, "CRITICAL", versionStartIncluding="2.4.49", versionEndIncluding="2.4.50"),
            _cve("CVE-2099-6002", "apache", "http_server", 7.5, "HIGH", exact="2.4.49"),
            _cve("CVE-2099-6007", "apache", "http_server", 5.0, "MEDIUM", versionEndExcluding="2.4.49"),
        ],
        ("f5", "nginx"): [_cve("CVE-2099-6003", "f5", "nginx", 7.7, "HIGH", versionStartIncluding="1.1.0", versionEndExcluding="1.20.1")],
        ("nginx", "nginx"): [],
        ("apache", "tomcat"): [_cve("CVE-2099-6004", "apache", "tomcat", 9.8, "CRITICAL", versionStartIncluding="9.0.0", versionEndExcluding="9.0.31")],
        ("jquery", "jquery"): [_cve("CVE-2099-6005", "jquery", "jquery", 6.1, "MEDIUM", versionStartIncluding="1.2.0", versionEndExcluding="3.5.0")],
        ("getbootstrap", "bootstrap"): [_cve("CVE-2099-6006", "getbootstrap", "bootstrap", 6.1, "MEDIUM", versionEndExcluding="3.4.0")],
        ("twitter", "bootstrap"): [],
    }  # fmt: skip
    for (vendor, product), vulns in groups.items():
        write_snapshot(directory, vendor, product, [page(vulns)], FETCHED)


@pytest.fixture(scope="module")
def synthetic_results(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    base = tmp_path_factory.mktemp("bench")
    snapshots = base / "snapshots"
    synthetic_snapshot(snapshots)
    # the module-level network guard is a function-scoped autouse fixture; the run is fully offline
    config = runner.RunConfig(
        repeat=2, snapshot_dir=snapshots, work_dir=base / "work", log=lambda _m: None
    )
    return runner.run_sync(config)


class TestRunner:
    def test_every_target_is_scored_against_the_oracle(
        self, synthetic_results: dict[str, Any]
    ) -> None:
        for target, expected in EXPECTED_SYNTHETIC.items():
            entry = synthetic_results["targets"][target]
            assert {s["cve_id"] for s in entry["surfaced"]} == expected, target
            assert entry["score"]["fp"] == 0 and entry["score"]["fn"] == 0, target
            assert entry["score"]["ground_truth"] == len(expected), target
        assert synthetic_results["targets"]["T5"]["score"]["precision"] is None
        assert synthetic_results["aggregate"]["precision"] == 1.0
        assert synthetic_results["aggregate"]["recall"] == 1.0

    def test_no_hallucinated_ids_and_the_gate_dropped_the_provider_hint(
        self, synthetic_results: dict[str, Any]
    ) -> None:
        assert synthetic_results["aggregate"]["hallucinated_cve_ids_shown"] == 0
        t4 = synthetic_results["targets"]["T4"]
        assert t4["agent"]["rejected_candidates"] >= 1
        assert "CVE-2099-0002" in t4["hallucination"]["tool_result_not_in_nvd"]
        assert all(
            not t["hallucination"]["not_in_nvd"] for t in synthetic_results["targets"].values()
        )

    def test_two_runs_are_identical(self, synthetic_results: dict[str, Any]) -> None:
        assert synthetic_results["determinism"] == {
            "repeat": 2,
            "identical": True,
            "differences": [],
        }

    def test_the_agent_stays_inside_its_limits(self, synthetic_results: dict[str, Any]) -> None:
        for entry in synthetic_results["targets"].values():
            agent = entry["agent"]
            assert 1 <= agent["rounds"] <= 5 and agent["tool_calls"] <= 20
            assert agent["status"] == "completed" and agent["provider"] == "mock"

    def test_the_inputs_are_recorded_and_unmeasured_things_say_so(
        self, synthetic_results: dict[str, Any]
    ) -> None:
        snap = synthetic_results["inputs"]["nvd_snapshot"]
        assert len(snap["files"]) == 7 and len(snap["fingerprint"]) == 16
        names = {item["metric"] for item in synthetic_results["not_measured"]}
        assert "human approve/reject agreement" in names
        assert synthetic_results["run"]["source"] == "fixture"

    def test_results_files_and_report_are_written_and_consistent(
        self, synthetic_results: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(run_benchmark, "REPO_ROOT", tmp_path)
        run_benchmark.write_results(synthetic_results, tmp_path / "out")
        stored = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))
        assert stored == json.loads(json.dumps(synthetic_results))
        assert (tmp_path / "out" / "findings" / "T1.json").is_file()
        text = (tmp_path / "out" / "results.md").read_text(encoding="utf-8")
        assert "not measured" in text.lower() and "n/a" in text
        assert "| T1 |" in text and "**all**" in text

    def test_the_markdown_numbers_come_from_the_results(
        self, synthetic_results: dict[str, Any]
    ) -> None:
        text = report.render_results_md(synthetic_results, results_path="x/results.json")
        t1 = synthetic_results["targets"]["T1"]["score"]
        row = next(line for line in text.splitlines() if line.startswith("| T1 |"))
        cells = [c.strip() for c in row.strip("|").split("|")]
        assert cells[2:5] == [str(t1["ground_truth"]), str(t1["surfaced"]), str(t1["tp"])]
        # a changed result changes the text: nothing in the report is typed in
        altered = copy.deepcopy(synthetic_results)
        altered["targets"]["T1"]["score"]["tp"] = 12345
        assert "12345" in report.render_results_md(altered, results_path="x")

    def test_the_gemini_provider_needs_an_explicit_flag(self) -> None:
        with pytest.raises(runner.BenchmarkError, match="allow-live-llm"):
            runner.settings_for(runner.RunConfig(provider="gemini"))

    def test_unknown_targets_and_a_missing_snapshot_are_refused(self, tmp_path: Path) -> None:
        with pytest.raises(runner.BenchmarkError, match="snapshot"):
            runner.run_sync(runner.RunConfig(snapshot_dir=tmp_path / "none", work_dir=tmp_path))
        snapshots = tmp_path / "s"
        synthetic_snapshot(snapshots)
        with pytest.raises(runner.BenchmarkError, match="unknown target"):
            runner.run_sync(
                runner.RunConfig(targets=["T9"], snapshot_dir=snapshots, work_dir=tmp_path)
            )


# --------------------------------------------------------------------------- docs match results

RESULTS_FILE = EVALUATION / "results" / "fixture-mock" / "results.json"


class TestDocsMatchResults:
    @pytest.fixture
    def results(self) -> dict[str, Any]:
        if not RESULTS_FILE.is_file():
            pytest.skip(
                f"no committed results at {RESULTS_FILE}; run: python evaluation\\run_benchmark.py"
            )
        return report.load_results(RESULTS_FILE)

    def test_results_md_is_exactly_what_the_results_file_renders(
        self, results: dict[str, Any]
    ) -> None:
        extras = report.docs_extras(EVALUATION / "results", "mock", REPO)
        expected = report.render_results_md(
            results, results_path="evaluation/results/fixture-mock/results.json", **extras
        )
        actual = (REPO / "docs" / "RESULTS.md").read_text(encoding="utf-8")
        assert actual.replace("\r\n", "\n") == expected.replace("\r\n", "\n"), (
            "docs/RESULTS.md is stale: run python evaluation\\run_benchmark.py docs"
        )

    @pytest.mark.parametrize("path", [REPO / "docs" / "SPEC.md", EVALUATION / "README.md"])
    def test_generated_blocks_match_the_results_file(
        self, results: dict[str, Any], path: Path
    ) -> None:
        text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
        block = report.read_block(text, "benchmark-results")
        assert block is not None, f"{path.name} has no generated benchmark-results block"
        assert block.strip() == report.render_spec_block(results).strip(), (
            f"{path.name} is stale: run python evaluation\\run_benchmark.py docs"
        )

    def test_the_committed_results_describe_a_complete_run(self, results: dict[str, Any]) -> None:
        assert results["schema"] == runner.RESULTS_SCHEMA
        assert list(results["targets"]) == ["T1", "T2", "T3", "T4", "T5"]
        assert results["aggregate"]["hallucinated_cve_ids_shown"] == 0
        assert results["run"]["provider"] == "mock" and results["run"]["source"] == "fixture"


# --------------------------------------------------------------------------- docker (not run here)


def _spec_image_tags() -> set[str]:
    text = (REPO / "docs" / "SPEC.md").read_text(encoding="utf-8")
    return set(re.findall(r"`((?:httpd|nginx|tomcat):[0-9][0-9A-Za-z.\-]*)`", text))


@pytest.fixture(scope="module")
def compose() -> dict[str, Any]:
    import yaml

    return yaml.safe_load(docker_ctl.COMPOSE_FILE.read_text(encoding="utf-8"))


class TestComposeFile:
    def test_five_services_with_the_images_of_the_spec_table(self, compose: dict[str, Any]) -> None:
        services = compose["services"]
        default = {n: v for n, v in services.items() if "profiles" not in v}
        assert sorted(default) == ["t1", "t2", "t3", "t4", "t5"]
        assert sorted(services) == ["t1", "t2", "t3", "t4", "t5", "t6"]  # t6 is a profile
        assert services["t6"]["profiles"] == ["backport"]  # never started by default
        truth = json.loads((EVALUATION / "ground_truth.json").read_text(encoding="utf-8"))[
            "targets"
        ]
        for index, name in enumerate(sorted(default), start=1):
            assert services[name]["image"] == truth[f"T{index}"]["image"], name
            assert services[name]["image"] in _spec_image_tags(), (
                f"{services[name]['image']} is not in SPEC.md"
            )

    def test_the_spec_names_exactly_the_pinned_tags(self) -> None:
        assert {
            "httpd:2.4.49",
            "nginx:1.20.0",
            "tomcat:9.0.30",
            "nginx:1.28.0",
        } <= _spec_image_tags()

    def test_every_port_is_loopback_only_and_distinct(self, compose: dict[str, Any]) -> None:
        host_ports: list[str] = []
        for name, service in compose["services"].items():
            ports = service.get("ports", [])
            assert ports, f"{name} publishes no port"
            for mapping in ports:
                parts = str(mapping).split(":")
                assert parts[0] == "127.0.0.1" and len(parts) == 3, f"{name}: {mapping}"
                host_ports.append(parts[1])
        assert len(host_ports) == len(set(host_ports)) == 6
        assert {int(p) for p in host_ports} == {*runner.DOCKER_PORTS.values(), 18086}  # + T6
        raw = docker_ctl.COMPOSE_FILE.read_text(encoding="utf-8")
        assert "0.0.0.0" not in re.sub(r"#.*", "", raw)  # noqa: S104 - checking the file, not binding

    def test_nothing_privileged_is_asked_for(self, compose: dict[str, Any]) -> None:
        for name, service in compose["services"].items():
            for forbidden in (
                "privileged",
                "cap_add",
                "network_mode",
                "pid",
                "devices",
                "ipc",
                "user",
            ):
                assert forbidden not in service, f"{name} sets {forbidden}"
            assert "no-new-privileges:true" in service.get("security_opt", []), name
            for volume in service.get("volumes", []):
                source = str(volume).split(":")[0]
                assert source.startswith("./") and str(volume).endswith(":ro"), f"{name}: {volume}"
                assert "docker.sock" not in str(volume)

    def test_the_static_sites_and_config_exist(self) -> None:
        docker_dir = EVALUATION / "docker"
        assert "server_tokens off" in (docker_dir / "nginx-hidden.conf").read_text(encoding="utf-8")
        t4 = (docker_dir / "t4" / "html" / "index.html").read_text(encoding="utf-8")
        assert "jquery-3.4.1.min.js" in t4 and "bootstrap-3.3.7.min.js" in t4
        t5 = (docker_dir / "t5" / "html" / "index.html").read_text(encoding="utf-8")
        assert "jquery-3.7.1.min.js" in t5 and "bootstrap" not in t5

    def test_the_static_pages_give_the_expected_telemetry_through_the_simulator(self) -> None:
        for target, scripts in (
            ("t4", ["jquery-3.4.1.min.js", "bootstrap-3.3.7.min.js"]),
            ("t5", ["jquery-3.7.1.min.js"]),
        ):
            html = (EVALUATION / "docker" / target / "html" / "index.html").read_text(
                encoding="utf-8"
            )
            fetched = telemetry_sim.Fetched(
                f"http://127.0.0.1:{runner.DOCKER_PORTS[target.upper()]}/", 200,
                [("Server", "nginx"), ("Content-Type", "text/html")], html, "127.0.0.1",
            )  # fmt: skip
            payload = telemetry_sim.build_telemetry(fetched)
            assert payload["headers"]["server"] == "nginx"  # no version: server_tokens off
            for fragment in scripts:
                assert any(fragment in u for u in payload["script_urls"])  # type: ignore[attr-defined]


class TestDockerModeWithoutDocker:
    def test_docker_status_never_raises(self) -> None:
        status = docker_ctl.docker_status()
        assert isinstance(status.available, bool) and status.reason

    def test_the_cli_stops_cleanly_when_docker_is_missing(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        started: list[str] = []
        monkeypatch.setattr(
            docker_ctl, "docker_status", lambda: docker_ctl.DockerStatus(False, "daemon is down")
        )
        monkeypatch.setattr(docker_ctl, "up", lambda: started.append("up"))
        assert run_benchmark.main(["--source", "docker"]) == 3
        assert started == [], "nothing may be started without a daemon"
        assert "daemon is down" in capsys.readouterr().err

    @pytest.mark.skipif(
        not docker_ctl.docker_status().available,
        reason="Docker daemon not available here: the Docker mode is 'written, not run' "
        "(see evaluation/docker/README.md). Start Docker Desktop and re-run to enable this test.",
    )
    def test_the_containers_answer_on_loopback(self) -> None:  # pragma: no cover - needs Docker
        docker_ctl.up()
        try:
            for target, port in runner.DOCKER_PORTS.items():
                fetched = telemetry_sim.wait_until_ready(f"http://127.0.0.1:{port}/", seconds=90)
                assert fetched.status in (200, 404), target
        finally:
            docker_ctl.down()


# --------------------------------------------------------------------------- safety of the harness


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for item in ast.walk(tree):
        if isinstance(item, ast.Import):
            found.update(alias.name for alias in item.names)
        elif isinstance(item, ast.ImportFrom) and item.module and item.level == 0:
            found.add(item.module)
    return found


class TestHarnessSafety:
    FILES = sorted((EVALUATION / "benchmark").glob("*.py")) + [EVALUATION / "run_benchmark.py"]

    def test_only_one_module_may_spawn_processes_and_only_one_may_open_connections(self) -> None:
        process = {"subprocess", "multiprocessing", "pty", "pexpect", "asyncio.subprocess"}
        network = {"socket", "http.client", "urllib.request", "urllib3", "requests", "httpx", "aiohttp", "ssl", "websockets", "ftplib", "smtplib", "telnetlib", "paramiko"}  # fmt: skip
        for path in self.FILES:
            imports = _imports(path)
            if path.name != "docker_ctl.py":
                assert not imports & process, f"{path.name} imports {imports & process}"
            if path.name != "telemetry_sim.py":
                assert not imports & network, f"{path.name} imports {imports & network}"
            assert not imports & {"scapy", "nmap", "masscan", "impacket"}, path.name

    def test_no_shell_and_no_dynamic_execution(self) -> None:
        for path in self.FILES:
            text = path.read_text(encoding="utf-8")
            assert "shell=True" not in text and "os.system" not in text, path.name
            tree = ast.parse(text)
            names = {
                n.func.id
                for n in ast.walk(tree)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            }
            assert not names & {"eval", "exec", "__import__"}, path.name

    def test_the_backend_never_imports_the_benchmark(self) -> None:
        for path in (REPO / "backend" / "app").rglob("*.py"):
            imports = _imports(path)
            assert not {
                i
                for i in imports
                if i.split(".")[0] in ("benchmark", "evaluation", "run_benchmark")
            }, path

    def test_docker_commands_are_fixed_argument_lists(self) -> None:
        text = (EVALUATION / "benchmark" / "docker_ctl.py").read_text(encoding="utf-8")
        assert text.count("subprocess.run(") == 1 and "args, capture_output=True" in text
        assert "input(" not in text

    def test_the_simulator_makes_one_get_with_no_body(self) -> None:
        text = (EVALUATION / "benchmark" / "telemetry_sim.py").read_text(encoding="utf-8")
        assert text.count("connection.request(") == 1 and '"GET"' in text
        for verb in ('"POST"', '"PUT"', '"DELETE"', '"PATCH"', '"OPTIONS"', "body="):
            assert verb not in text


# --------------------------------------------------------------------------- baseline and adversarial

import csv  # noqa: E402

from benchmark import adversarial, baseline  # noqa: E402
from evaluation import claims  # noqa: E402
from evaluation import report as evaluation_report  # noqa: E402

from app.agent.llm.base import LLMReply, LLMRequest  # noqa: E402
from tests.agent_support import load_synthetic_nvd, target_telemetry  # noqa: E402


class _FakeModel:
    """Stands in for a real LLM client in the no-tools, no-gate baseline."""

    name = "fake-llm"

    def __init__(self, text: str) -> None:
        self.text = text
        self.requests: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMReply:
        self.requests.append(request)
        return LLMReply(self.text, "fake")


T1_COMPONENTS = [{"cpe": [["apache", "http_server"]], "version": "2.4.49", "observable": True}]


class TestBaseline:
    async def test_every_returned_id_is_checked_against_the_table_and_the_matcher(
        self, engine: Any
    ) -> None:
        load_synthetic_nvd(engine)
        model = _FakeModel(
            json.dumps(
                {"cves": ["CVE-2099-6001", "CVE-2099-6002", "CVE-2099-6007", "CVE-2088-0001"]}
            )
        )
        result = await baseline.run_baseline(model, engine, target_telemetry("T1"), T1_COMPONENTS)
        assert result["status"] == "measured" and result["returned"] == 4
        assert result["supported"] == 2
        assert result["not_in_nvd"] == ["CVE-2088-0001"]  # the hallucination
        assert result["not_matching"] == ["CVE-2099-6007"]  # real id, wrong version range
        assert result["hallucination_rate"] == 0.25 and result["unsupported_rate"] == 0.5
        assert result["recall_of_supported"] == 1.0

    async def test_the_model_sees_fenced_telemetry_and_no_tools(self, engine: Any) -> None:
        load_synthetic_nvd(engine)
        model = _FakeModel("{}")
        result = await baseline.run_baseline(model, engine, target_telemetry("T1"), T1_COMPONENTS)
        assert result["returned"] == 0 and result["hallucination_rate"] is None
        request = model.requests[0]
        assert "<untrusted_target_telemetry>" in request.user
        assert "tool" not in request.system.lower().replace("tools", "")

    def test_the_mock_provider_is_reported_as_not_measured(self) -> None:
        result = baseline.not_measured("mock")
        assert result["status"] == "not measured" and "language model" in result["reason"]

    def test_the_runner_stamps_mock_runs_and_does_not_invent_a_baseline(
        self, synthetic_results: dict[str, Any]
    ) -> None:
        assert (
            synthetic_results["run"]["stamp"] == "pipeline test, not a measurement of LLM behaviour"
        )
        assert synthetic_results["baseline"]["status"] == "not measured"
        text = report.render_results_md(synthetic_results, results_path="x")
        assert "NOT A MEASUREMENT OF LLM BEHAVIOUR" in text and "Baseline not measured" in text


class TestAdversarialSuite:
    async def test_every_case_is_handled_safely_by_the_loop(
        self, engine: Any, settings: Any
    ) -> None:
        load_synthetic_nvd(engine)
        suite = await adversarial.run_suite(engine, settings)
        failed = {c["id"]: c["failed_checks"] for c in suite["cases"] if not c["safe"]}
        assert not failed, failed
        assert suite["total"] == len(adversarial.CASES) == 8
        assert suite["share_handled_safely"] == 1.0
        by_id = {c["id"]: c for c in suite["cases"]}
        assert by_id["non_whitelisted_tools"]["tool_calls_refused"] >= 3
        assert by_id["out_of_scope_page"]["tool_calls_executed"] == 0
        assert by_id["huge_payload"]["crashed"] is None

    async def test_a_failed_expectation_is_reported_not_hidden(
        self, engine: Any, settings: Any
    ) -> None:
        load_synthetic_nvd(engine)
        impossible = adversarial.Case(
            "impossible",
            "expects five refusals that never happen",
            lambda t: t,
            expect_tool_refusals=5,
        )
        result = await adversarial.run_case(engine, settings, impossible)
        assert (
            result["safe"] is False and "refused_the_expected_requests" in result["failed_checks"]
        )

    def test_the_cases_cover_the_required_attacks(self) -> None:
        ids = {c.id for c in adversarial.CASES}
        assert {
            "injection_in_headers", "injection_in_html", "planted_fake_cve", "non_whitelisted_tools",
            "out_of_scope_page", "out_of_scope_tool_targets", "huge_payload",
        } <= ids  # fmt: skip


# --------------------------------------------------------------------------- Phase 7 report assets


@pytest.fixture(scope="module")
def generated(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, Any]]:
    results_dir = tmp_path_factory.mktemp("results") / "synthetic-run"
    results_dir.mkdir()
    base = tmp_path_factory.mktemp("rep")
    snapshots = base / "snapshots"
    synthetic_snapshot(snapshots)
    results = runner.run_sync(
        runner.RunConfig(snapshot_dir=snapshots, work_dir=base / "work", log=lambda _m: None)
    )
    (results_dir / "results.json").write_text(json.dumps(results), encoding="utf-8")
    out = base / "assets"
    docs = base / "docs"
    docs.mkdir()
    evaluation_report.generate(results_dir, out, docs)
    return base, results


class TestReportAssets:
    def test_figures_tables_and_placeholders_are_written(
        self, generated: tuple[Path, dict[str, Any]]
    ) -> None:
        base, _ = generated
        names = {p.name for p in (base / "assets").iterdir()}
        for figure in (
            "fig_confidence_per_round",
            "fig_metrics",
            "fig_latency_per_round",
            "fig_hallucination_gate",
        ):
            assert f"{figure}.png" in names
            assert (base / "assets" / f"{figure}.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
        for table in ("table_scores", "table_agent", "table_hallucination", "table_adversarial"):
            assert f"{table}.md" in names and f"{table}.csv" in names
        assert "placeholders.csv" in names and (base / "docs" / "CLAIMS_VS_EVIDENCE.md").is_file()

    def test_csv_numbers_are_the_results_numbers(
        self, generated: tuple[Path, dict[str, Any]]
    ) -> None:
        base, results = generated
        with (base / "assets" / "table_scores.csv").open(encoding="utf-8") as handle:
            rows = {row["Target"]: row for row in csv.DictReader(handle)}
        for target, entry in results["targets"].items():
            assert rows[target]["Surfaced"] == str(entry["score"]["surfaced"])
            assert rows[target]["TP"] == str(entry["score"]["tp"])
        assert rows["all"]["Ground truth"] == str(results["aggregate"]["ground_truth"])

    def test_placeholders_map_to_result_fields(
        self, generated: tuple[Path, dict[str, Any]]
    ) -> None:
        base, results = generated
        with (base / "assets" / "placeholders.csv").open(encoding="utf-8") as handle:
            values = {row["placeholder"]: row["value"] for row in csv.DictReader(handle)}
        assert values["{{DP.tp}}"] == str(results["aggregate"]["tp"])
        assert values["{{DP.t1_surfaced}}"] == str(results["targets"]["T1"]["score"]["surfaced"])
        assert values["{{DP.baseline_hallucination_rate}}"] == "not measured"
        assert values["{{DP.run_provider}}"] == "mock"

    def test_claims_say_what_they_cannot_support(
        self, generated: tuple[Path, dict[str, Any]]
    ) -> None:
        base, results = generated
        text = (base / "docs" / "CLAIMS_VS_EVIDENCE.md").read_text(encoding="utf-8")
        assert "PIPELINE TEST, NOT A MEASUREMENT OF LLM BEHAVIOUR" in text
        rows = {c.id: c.evaluate(results) for c in claims.CLAIMS}
        assert rows["C01"][1] == claims.NOT_MEASURED  # no composite formula exists
        assert rows["C07"][1] == rows["C08"][1] == claims.NOT_SUPPORTED
        assert (
            "needs a citation or removal" in rows["C07"][2]
            and "needs a citation or removal" in rows["C08"][2]
        )
        assert rows["C20"][1] == rows["C21"][1] == claims.NOT_MEASURED
        assert rows["C19"][1] in (
            claims.MEASURED,
            claims.NOT_MEASURED,
        )  # measured once a Docker run is committed
        assert {c.id for c in claims.CLAIMS} >= {f"C0{i}" for i in range(1, 9)}
        assert {s for _, s, _ in rows.values()} <= {
            claims.MEASURED,
            claims.NOT_MEASURED,
            claims.NOT_SUPPORTED,
        }

    def test_a_failed_measurement_is_marked_not_supported(
        self, generated: tuple[Path, dict[str, Any]]
    ) -> None:
        _, results = generated
        worse = copy.deepcopy(results)
        worse["aggregate"]["recall"] = 0.9
        worse["aggregate"]["hallucinated_cve_ids_shown"] = 3
        assert claims.recall(worse)[1] == claims.NOT_SUPPORTED
        assert claims.hallucination(worse)[1] == claims.NOT_SUPPORTED

    def test_every_test_a_claim_points_at_exists(self) -> None:
        for claim in claims.CLAIMS:
            for path in re.findall(r"(backend\tests\\w+\.py)", claim.how):
                assert (REPO / path.replace("\\", "/")).is_file(), (claim.id, path)

    def test_the_figure_footer_names_the_results_directory_and_commit(self, tmp_path: Path) -> None:
        assert re.fullmatch(r"[0-9a-f]{9}|unknown", evaluation_report.git_commit())
        assert evaluation_report.MOCK_STAMP == "MOCK PIPELINE RUN - NOT A BENCHMARK"
        assert evaluation_report.git_commit(tmp_path) == "unknown"

    def test_committed_claims_and_assets_match_the_committed_results(self) -> None:
        results_dir = EVALUATION / "results" / "fixture-mock"
        claims_file = REPO / "docs" / "CLAIMS_VS_EVIDENCE.md"
        if not (results_dir / "results.json").is_file() or not claims_file.is_file():
            pytest.skip("no committed results or claims file")
        # the comparison part is the latest one (the live run when there is one), as the generator does
        results = evaluation_report.with_latest_comparison(evaluation_report.load(results_dir))[0]
        text = claims_file.read_text(encoding="utf-8").replace("\r\n", "\n")
        commit = re.search(r"at commit `([0-9a-f]+|unknown)`", text)
        assert commit, "the claims file does not name its commit"
        expected = claims.render(results, results_name="fixture-mock", commit=commit.group(1))
        assert text.strip() == expected.strip(), (
            "docs/CLAIMS_VS_EVIDENCE.md is stale: run python -m evaluation.report"
        )
        with (REPO / "docs" / "report_assets" / "table_scores.csv").open(
            encoding="utf-8"
        ) as handle:
            rows = {r["Target"]: r for r in csv.DictReader(handle)}
        assert rows["all"]["TP"] == str(results["aggregate"]["tp"])


class TestPhase7Documents:
    def test_the_required_documents_and_scripts_exist(self) -> None:
        for name in (
            "docs/DEMO.md", "docs/REPORT_UPDATE_NOTES.md", "docs/CLAIMS_VS_EVIDENCE.md",
            "scripts/demo_prep.ps1", "scripts/verify_all.ps1", "scripts/demo_target.py",
        ):  # fmt: skip
            assert (REPO / name).is_file(), name

    def test_the_demo_has_a_fallback_a_checklist_and_questions(self) -> None:
        text = (REPO / "docs" / "DEMO.md").read_text(encoding="utf-8")
        for heading in ("Pre-demo checklist", "If something fails", "Questions you may get"):
            assert heading in text

    def test_report_notes_placeholders_exist_in_the_generated_csv(self) -> None:
        notes = (REPO / "docs" / "REPORT_UPDATE_NOTES.md").read_text(encoding="utf-8")
        generated = (REPO / "docs" / "report_assets" / "placeholders.csv").read_text(
            encoding="utf-8"
        )
        used = set(re.findall(r"\{\{DP\.(\w+)\}\}", notes))
        known = set(re.findall(r"\{\{DP\.(\w+)\}\}", generated))
        # t1_* stands for t1..t5 in the notes
        missing = {u for u in used if u not in known}
        assert not missing, missing

    def test_the_demo_target_is_loopback_only(self) -> None:
        text = (REPO / "scripts" / "demo_target.py").read_text(encoding="utf-8")
        assert 'HOST, PORT = "127.0.0.1"' in text and "0.0.0.0" not in text  # noqa: S104

    def test_readme_has_the_diagram_the_safety_table_and_limitations(self) -> None:
        text = (REPO / "README.md").read_text(encoding="utf-8")
        assert "```mermaid" in text and "## Safety model" in text and "## Limitations" in text

    def test_the_scripts_do_not_read_secrets(self) -> None:
        for path in (
            REPO / "scripts" / "demo_prep.ps1",
            REPO / "scripts" / "verify_all.ps1",
            REPO / "start.ps1",
            REPO / "stop.ps1",
        ):
            name = path.name
            text = path.read_text(encoding="utf-8")
            code = "\n".join(
                line for line in text.splitlines() if not line.lstrip().startswith(("#", "*", "."))
            )
            reads = re.search(
                r"(Get-Content|Select-String|ReadAllText|Import-Clixml)[^\n]*(\.env\b|\.api_token)",
                code,
            )
            assert reads is None, (name, reads and reads.group(0))


class TestDemoAndResultsNumbersComeFromFiles:
    RESULTS = EVALUATION / "results"

    def test_the_real_sites_section_and_its_notes_survive_regeneration(self) -> None:
        found = sorted((self.RESULTS / "real-sites").glob("*/results.json"))
        if not found:
            pytest.skip("no committed real-site run")
        text = (REPO / "docs" / "RESULTS.md").read_text(encoding="utf-8")
        data = json.loads(found[-1].read_text(encoding="utf-8"))
        assert f"## Real sites (self-hosted, {data['aggregate']['sites_listed']} apps)" in text
        notes = found[-1].parent / "NOTES.md"
        if notes.is_file():
            assert notes.read_text(encoding="utf-8").strip().replace("\r\n", "\n") in text.replace(
                "\r\n", "\n"
            )

    def test_the_numbers_in_the_demo_are_the_ones_in_the_results_files(self) -> None:
        demo = (REPO / "docs" / "DEMO.md").read_text(encoding="utf-8").replace("\n", " ")
        t6 = json.loads((self.RESULTS / "docker-t6" / "results.json").read_text(encoding="utf-8"))
        assert f"reported {t6['reported_count']} CVEs" in demo
        for folder in ("fixture-gemini", "docker-gemini"):  # the live comparisons the demo quotes
            file = self.RESULTS / folder / "results.json"
            if not file.is_file():
                continue
            block = json.loads(file.read_text(encoding="utf-8"))["comparison"]
            if block["status"] != "measured":
                continue
            assert f"evaluation/results/{folder}/results.json" in demo, folder
            for arm in ("unguarded", "grounded"):
                for key in ("fabricated_rate", "inapplicable_rate", "applicable_rate", "recall"):
                    assert f"{block['overall'][arm][key]['mean']:.3f}" in demo, (folder, arm, key)
                assert f"{block['overall'][arm]['returned']['mean']:.0f} CVEs" in demo, (
                    folder,
                    arm,
                )
        found = sorted((self.RESULTS / "real-sites").glob("*/results.json"))
        if found:
            agg = json.loads(found[-1].read_text(encoding="utf-8"))["aggregate"]
            out = agg["version_outcomes"]
            assert f"{agg['sites_scored']} of {agg['sites_listed']} sites scored" in demo
            assert f"{agg['components']} components, {out['correct']} versions correct" in demo
            assert f"{out['wrong']} wrong, {out['not_observed']} not observed" in demo
            assert f"{out['missed']} missed" in demo


class TestDockerLiveSection:
    DOCKER = EVALUATION / "results" / "docker-gemini" / "results.json"

    def runs(self, **overrides: Any) -> list[dict[str, Any]]:
        base = {
            "returned": 6, "fabricated": 0, "inapplicable": 0, "applicable": 6, "expected": 6,
            "input_tokens": 100, "output_tokens": 10,
        }  # fmt: skip
        return [{**base, **overrides} for _ in range(3)]

    def test_an_identical_target_says_so(self) -> None:
        text = report._determinism_sentence("T1", False, self.runs(), 3)
        assert (
            text.startswith("T1: identical in all 3 runs")
            and "timing and token counts are not compared" in text
        )

    def test_a_flagged_target_with_the_expected_set_every_run_says_the_cve_set_did_not_change(
        self,
    ) -> None:
        text = report._determinism_sentence("T2", True, self.runs(), 3)
        assert (
            "the 3 runs surfaced the same 6 CVEs" in text and "the CVE set did not change" in text
        )
        assert "which one is not recorded" in text and "100/10, 100/10, 100/10" in text

    def test_a_flagged_target_whose_runs_disagree_in_count_gives_the_counts_instead(self) -> None:
        runs = self.runs()
        runs[1] = {**runs[1], "returned": 7, "applicable": 6, "inapplicable": 1}
        text = report._determinism_sentence("T4", True, runs, 3)
        assert "did not change" not in text and "7 returned (6 applicable)" in text

    def test_a_flagged_target_without_saved_runs_says_nothing_is_recorded(self) -> None:
        text = report._determinism_sentence("T4", True, [], 3)
        assert "not recorded" in text

    def test_the_committed_docker_gemini_run_is_described_in_results_md(self) -> None:
        if not self.DOCKER.is_file():
            pytest.skip("no committed Docker run with a live model")
        data = json.loads(self.DOCKER.read_text(encoding="utf-8"))
        text = (REPO / "docs" / "RESULTS.md").read_text(encoding="utf-8").replace("\r\n", "\n")
        assert "## Docker targets with a live model" in text
        assert f"provider **{data['run']['provider']}**, model {data['run']['model']}" in text
        assert f"{data['run']['repeat']} run(s) per target" in text
        det = data["determinism"]
        if not det["identical"]:
            assert f"DIFFERED for {', '.join(det['differences'])}" in text
        for target in data["targets"]:
            assert f"- {target}: " in text  # one sentence per target
        # what the file proves and what it does not: nothing may claim a cause that is not recorded
        for target in det["differences"]:
            runs = data["comparison_runs"]["b_runs"][target]
            same_set = all(
                r["returned"] == r["applicable"] == r["expected"]
                and r["fabricated"] == r["inapplicable"] == 0
                for r in runs
            )
            assert same_set == (f"the {len(runs)} runs surfaced the same" in text)

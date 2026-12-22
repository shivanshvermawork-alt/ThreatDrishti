"""Real-site evaluation harness. All data here is SYNTHETIC (invented hosts, fake transports, the
synthetic CVE-2099-* snapshot) except the loopback server tests, which talk to a local test server."""

from __future__ import annotations

import ast
import json
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "evaluation"))

import run_real_sites  # noqa: E402
from benchmark import runner  # noqa: E402
from realsites import collector, config, evaluate, report, scoring  # noqa: E402

from app.export_telemetry import export_telemetry, latest_by_host  # noqa: E402
from app.models import AuditLog  # noqa: E402
from tests.conftest import make_settings  # noqa: E402
from tests.test_benchmark import synthetic_snapshot  # noqa: E402

EVALUATION = REPO / "evaluation"
REAL_SETTINGS_FOR = runner.settings_for  # before the fixtures replace it


def site_dict(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": "demo-a",
        "url": "https://a.example.test/",
        "owner_permission": "own",
        "true_components": [
            {"product": "apache_httpd", "version": "2.4.49", "source_of_truth": "server config"}
        ],
    }
    base.update(over)
    return base


def parsed(*sites: dict[str, Any]) -> config.SitesFile:
    return config.parse_sites({"contact": "me@example.test", "sites": list(sites)})


# --------------------------------------------------------------------------- the sites file


class TestPermissions:
    @pytest.mark.parametrize(
        "value", [None, "", "none", "Own", "OWN", "owner", "yes", "unknown", True, 1]
    )
    def test_anything_but_the_two_allowed_values_refuses_the_run(self, value: Any) -> None:
        with pytest.raises(config.PermissionRefused) as info:
            parsed(site_dict(owner_permission=value))
        assert "Nothing was requested" in str(info.value) and "demo-a" in str(info.value)

    @pytest.mark.parametrize("value", ["own", "explicit_permission_testing_site"])
    def test_the_two_allowed_values_are_accepted(self, value: str) -> None:
        assert parsed(site_dict(owner_permission=value)).sites[0].owner_permission == value

    def test_one_bad_site_refuses_the_whole_file_even_if_others_are_fine(self) -> None:
        with pytest.raises(config.PermissionRefused):
            parsed(
                site_dict(),
                site_dict(name="demo-b", url="https://b.example.test/", owner_permission="friend"),
            )

    def test_the_cli_refuses_before_any_request(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        file = tmp_path / "sites.yaml"
        file.write_text(
            yaml.safe_dump({"sites": [site_dict(owner_permission="pending")]}), encoding="utf-8"
        )
        monkeypatch.setattr(
            collector, "http_transport", lambda *a: pytest.fail("a request was made")
        )
        assert run_real_sites.main(["--config", str(file)]) == 4
        assert "refused:" in capsys.readouterr().err

    def test_the_example_file_is_valid_and_made_up(self) -> None:
        sites = config.load_sites(config.EXAMPLE_CONFIG)
        assert {s.name for s in sites.sites} == {"my-blog", "my-api-docs"}
        assert all(s.host.endswith("example.com") for s in sites.sites)
        assert sites.contact == "you@example.com"

    def test_the_private_sites_file_is_git_ignored(self) -> None:
        ignore = (REPO / ".gitignore").read_text(encoding="utf-8")
        assert "evaluation/real_sites.yaml" in ignore and "evaluation/real-telemetry/" in ignore


class TestSitesFileValidation:
    def test_unknown_product_names_the_known_ones(self) -> None:
        with pytest.raises(config.ConfigError, match="unknown product"):
            parsed(
                site_dict(
                    true_components=[{"product": "mystery", "version": "1", "source_of_truth": "x"}]
                )
            )

    def test_a_known_version_needs_a_source_of_truth(self) -> None:
        with pytest.raises(config.ConfigError, match="source_of_truth"):
            parsed(site_dict(true_components=[{"product": "nginx", "version": "1.2.3"}]))

    @pytest.mark.parametrize(
        "url",
        [
            "ftp://a.example.test/",
            "https://user:pw@a.example.test/",
            "https://a.example.test/?x=1",
            "a.example.test",
            "https://a.example.test/#f",
        ],
    )
    def test_bad_urls(self, url: str) -> None:
        with pytest.raises(config.ConfigError):
            parsed(site_dict(url=url))

    def test_two_sites_on_one_host_are_refused(self) -> None:
        with pytest.raises(config.ConfigError, match="listed twice"):
            parsed(site_dict(), site_dict(name="demo-b"))

    def test_duplicate_names_and_empty_files(self) -> None:
        with pytest.raises(config.ConfigError, match="duplicate"):
            parsed(site_dict(), site_dict(url="https://b.example.test/"))
        with pytest.raises(config.ConfigError):
            config.parse_sites({"sites": []})
        with pytest.raises(config.ConfigError):
            config.parse_sites([1, 2])

    def test_a_missing_file_says_what_to_do(self, tmp_path: Path) -> None:
        with pytest.raises(config.ConfigError, match="real_sites.example.yaml"):
            config.load_sites(tmp_path / "nope.yaml")

    def test_a_null_version_means_hidden(self) -> None:
        site = parsed(site_dict(true_components=[{"product": "nginx", "version": None}])).sites[0]
        assert site.true_components[0].version is None


# --------------------------------------------------------------------------- the collector


class Recorder:
    """A fake transport: routes by path, records every request."""

    def __init__(
        self, robots: Callable[[], collector.Response] | None = None, page_status: int = 200
    ) -> None:
        self.calls: list[tuple[str, str]] = []
        self.robots = robots or (lambda: collector.Response(404, [], b""))
        self.page_status = page_status

    def __call__(self, url: str, agent: str, timeout: float) -> collector.Response:
        self.calls.append((url, agent))
        if url.endswith("/robots.txt"):
            return self.robots()
        return collector.Response(
            self.page_status,
            [
                ("Server", "Apache/2.4.49 (Unix)"),
                ("Content-Type", "text/html"),
                ("Location", "https://evil.test/"),
            ],
            b"<html><head><title>demo</title></head><body></body></html>",
            "203.0.113.5",
        )


def robots(text: str, status: int = 200) -> Callable[[], collector.Response]:
    return lambda: collector.Response(status, [], text.encode())


def make_collector(site_file: config.SitesFile, transport: Recorder) -> collector.Collector:
    return collector.Collector(site_file.sites, site_file.contact, transport=transport, pause=0)


class TestCollector:
    def test_one_robots_request_and_one_page_request_per_site(self) -> None:
        sites, rec = parsed(site_dict()), Recorder()
        got = make_collector(sites, rec).collect(sites.sites[0])
        assert [u for u, _ in rec.calls] == [
            "https://a.example.test/robots.txt",
            "https://a.example.test/",
        ]
        assert got.requests == 2 and got.telemetry["headers"]["server"] == "Apache/2.4.49 (Unix)"

    def test_it_identifies_itself_with_a_contact(self) -> None:
        sites, rec = parsed(site_dict()), Recorder()
        make_collector(sites, rec).collect(sites.sites[0])
        agents = {a for _, a in rec.calls}
        assert len(agents) == 1
        agent = agents.pop()
        assert agent.startswith("ThreatDrishtiAI-evaluation/1") and "me@example.test" in agent
        assert "passive single GET" in agent

    def test_a_third_request_is_impossible(self) -> None:
        sites, rec = parsed(site_dict()), Recorder()
        c = make_collector(sites, rec)
        c.collect(sites.sites[0])
        with pytest.raises(collector.CollectorError, match="request limit"):
            c._get(sites.sites[0], "https://a.example.test/other")
        assert len(rec.calls) == 2

    def test_unlisted_hosts_are_refused_before_any_request(self) -> None:
        sites, rec = parsed(site_dict()), Recorder()
        c = make_collector(sites, rec)
        for url in (
            "https://other.example.test/",
            "http://a.example.test/",
            "https://a.example.test:8443/",
            "https://a.example.test.evil.test/",
        ):
            with pytest.raises(collector.HostRefused):
                c._get(sites.sites[0], url)
        assert rec.calls == []

    def test_a_site_of_another_run_is_refused(self) -> None:
        a = parsed(site_dict())
        b = parsed(site_dict(name="demo-b", url="https://b.example.test/"))
        rec = Recorder()
        with pytest.raises(collector.HostRefused):
            make_collector(a, rec)._get(b.sites[0], "https://b.example.test/")
        assert rec.calls == []

    def test_robots_disallow_means_the_page_is_never_requested(self) -> None:
        sites, rec = parsed(site_dict()), Recorder(robots("User-agent: *\nDisallow: /\n"))
        with pytest.raises(collector.RobotsDisallowed, match="disallows"):
            make_collector(sites, rec).collect(sites.sites[0])
        assert [u for u, _ in rec.calls] == ["https://a.example.test/robots.txt"]

    def test_a_rule_naming_this_agent_is_honoured_even_if_others_are_allowed(self) -> None:
        text = "User-agent: ThreatDrishtiAI-evaluation\nDisallow: /\n\nUser-agent: *\nAllow: /\n"
        sites, rec = parsed(site_dict()), Recorder(robots(text))
        with pytest.raises(collector.RobotsDisallowed):
            make_collector(sites, rec).collect(sites.sites[0])

    def test_a_disallow_for_another_path_does_not_block(self) -> None:
        sites, rec = parsed(site_dict()), Recorder(robots("User-agent: *\nDisallow: /admin/\n"))
        assert make_collector(sites, rec).collect(sites.sites[0]).telemetry["status_code"] == 200

    @pytest.mark.parametrize("status", [404, 403, 410])
    def test_a_missing_robots_file_means_no_restrictions(self, status: int) -> None:
        sites, rec = parsed(site_dict()), Recorder(robots("", status))
        assert make_collector(sites, rec).collect(sites.sites[0]).requests == 2

    @pytest.mark.parametrize("status", [500, 503, 429])
    def test_robots_server_errors_count_as_disallowed(self, status: int) -> None:
        sites, rec = parsed(site_dict()), Recorder(robots("", status))
        with pytest.raises(collector.RobotsDisallowed, match="RFC 9309"):
            make_collector(sites, rec).collect(sites.sites[0])
        assert len(rec.calls) == 1

    def test_an_unreachable_robots_file_skips_the_site(self) -> None:
        def broken() -> collector.Response:
            raise collector.CollectorError("connection refused")

        sites, rec = parsed(site_dict()), Recorder(broken)
        with pytest.raises(collector.RobotsDisallowed, match="treated as disallowed"):
            make_collector(sites, rec).collect(sites.sites[0])
        assert len(rec.calls) == 1

    def test_redirects_are_noted_and_never_followed(self) -> None:
        sites, rec = parsed(site_dict()), Recorder(page_status=301)
        got = make_collector(sites, rec).collect(sites.sites[0])
        assert any("redirect to https://evil.test/" in n and "not followed" in n for n in got.notes)
        assert len(rec.calls) == 2

    def test_telemetry_is_built_like_the_extensions(self) -> None:
        sites = parsed(site_dict())

        def page(url: str, agent: str, timeout: float) -> collector.Response:
            if url.endswith("robots.txt"):
                return collector.Response(404, [], b"")
            return collector.Response(
                200,
                [("Server", "nginx"), ("Set-Cookie", "sid=SECRET123; Path=/"), ("X-Secret", "no")],
                b'<html><script src="/a.js?token=abc"></script></html>',
            )

        got = collector.Collector(sites.sites, "x", transport=page, pause=0).collect(sites.sites[0])
        assert got.telemetry["cookie_names"] == ["sid"] and "SECRET123" not in json.dumps(
            got.telemetry
        )
        assert "x-secret" not in got.telemetry["headers"]
        assert got.telemetry["script_urls"] == ["https://a.example.test/a.js"]  # no query token

    def test_a_pause_is_kept_between_sites(self) -> None:
        sites = parsed(site_dict(), site_dict(name="demo-b", url="https://b.example.test/"))
        slept: list[float] = []
        c = collector.Collector(
            sites.sites, "x", transport=Recorder(), pause=2.5, sleep=slept.append
        )
        for site in sites.sites:
            c.collect(site)
        assert slept == [2.5]


class LoopbackServer:
    """A real local HTTP server (127.0.0.1) that records what the collector sends."""

    def __init__(self, robots_text: str | None) -> None:
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                outer.requests.append((self.command, self.path, dict(self.headers)))
                if self.path == "/robots.txt":
                    if robots_text is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    body = robots_text.encode()
                else:
                    body = b"<html><title>loop</title></html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a: Any) -> None:
                pass

            def version_string(self) -> str:
                return "nginx/1.24.0"

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> LoopbackServer:
        self.thread.start()
        return self

    def __exit__(self, *_a: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


class TestRealTransportOnLoopback:
    def sites(self, port: int) -> config.SitesFile:
        return parsed(site_dict(name="loop", url=f"http://127.0.0.1:{port}/"))

    def test_exactly_two_get_requests_and_the_user_agent(self) -> None:
        with LoopbackServer(None) as server:
            sites = self.sites(server.port)
            got = collector.Collector(sites.sites, "me@example.test", pause=0).collect(
                sites.sites[0]
            )
        assert [(m, p) for m, p, _ in server.requests] == [("GET", "/robots.txt"), ("GET", "/")]
        for _, _, headers in server.requests:
            assert headers["User-Agent"].startswith("ThreatDrishtiAI-evaluation/1")
            assert "me@example.test" in headers["User-Agent"] and "Cookie" not in headers
        assert got.telemetry["headers"]["server"] == "nginx/1.24.0"
        assert got.telemetry["remote_ip"] == "127.0.0.1"

    def test_disallowed_means_only_robots_txt_is_requested(self) -> None:
        with LoopbackServer("User-agent: *\nDisallow: /\n") as server:
            sites = self.sites(server.port)
            with pytest.raises(collector.RobotsDisallowed):
                collector.Collector(sites.sites, "x", pause=0).collect(sites.sites[0])
        assert [p for _, p, _ in server.requests] == ["/robots.txt"]

    def test_a_closed_port_is_a_clean_error(self) -> None:
        with pytest.raises(collector.CollectorError):
            collector.http_transport("http://127.0.0.1:9/", "agent", 1.0)


# --------------------------------------------------------------------------- scoring


NAMES = {"apache_httpd": "Apache HTTP Server", "nginx": "nginx", "jquery": "jQuery"}


def comp(
    true: str | None,
    detected: list[dict[str, Any]],
    surfaced: set[str],
    expected: set[str] | None,
    product: str = "apache_httpd",
) -> dict[str, Any]:
    info = {c: {"technology": NAMES[product]} for c in surfaced}
    exp = scoring.Expected(
        None if expected is None else frozenset(expected),
        "" if expected is not None else "oracle unavailable",
    )
    return scoring.score_component(product, true, "server config", detected, info, exp, NAMES)


class TestScoringEdgeCases:
    def test_correct_version_scores_cves_against_the_oracle(self) -> None:
        c = comp(
            "2.4.49",
            [{"id": "apache_httpd", "version": "2.4.49"}],
            {"A", "B", "X"},
            {"A", "B", "C"},
        )
        assert c["version_outcome"] == "correct"
        assert (
            c["cve_scoring"]["tp"] == 2
            and c["cve_scoring"]["fp"] == 1
            and c["cve_scoring"]["fn"] == 1
        )
        assert c["false_positive_cves"] == ["X"] and c["missed_cves"] == ["C"]

    def test_a_leading_v_is_not_an_error(self) -> None:
        assert (
            comp("1.2.3", [{"id": "apache_httpd", "version": "v1.2.3"}], set(), set())[
                "version_outcome"
            ]
            == "correct"
        )

    def test_wrong_version_is_an_error_and_its_cves_are_reported_separately(self) -> None:
        c = comp("2.4.49", [{"id": "apache_httpd", "version": "2.4.40"}], {"A", "Z"}, {"A", "B"})
        assert c["version_outcome"] == "wrong"
        assert c["cve_scoring"] == "not scored: the version was misread"
        assert c["misread"] == {
            "surfaced_for_misread_version": 2,
            "of_which_in_true_version_set": 1,
            "not_in_true_version_set": 1,
            "expected_for_true_version": 2,
        }

    def test_a_hidden_version_reported_as_unknown_is_correct(self) -> None:
        c = comp(None, [{"id": "nginx", "version": None}], set(), None, "nginx")
        assert c["version_outcome"] == "unknown_correct" and c["expected_cves"] is None

    def test_a_hidden_truth_with_an_asserted_version_cannot_be_judged(self) -> None:
        c = comp(None, [{"id": "nginx", "version": "1.0"}], set(), None, "nginx")
        assert c["version_outcome"] == "unverifiable"

    def test_a_known_version_that_was_not_observed(self) -> None:
        c = comp("1.24.0", [{"id": "nginx", "version": None}], set(), {"A", "B"}, "nginx")
        assert c["version_outcome"] == "not_observed" and c["not_surfaced_expected"] == 2
        assert "anomaly" not in c

    def test_cves_without_a_version_are_flagged_as_an_anomaly(self) -> None:
        c = comp("1.24.0", [{"id": "nginx", "version": None}], {"A"}, {"A"}, "nginx")
        assert "anomaly" in c

    def test_a_component_that_was_not_detected_is_missed(self) -> None:
        c = comp("3.4.1", [], set(), {"A"}, "jquery")
        assert c["version_outcome"] == "missed" and c["detected"] is False

    def test_no_oracle_data_means_not_measured_never_zero(self) -> None:
        c = comp("2.4.49", [{"id": "apache_httpd", "version": "2.4.49"}], {"A"}, None)
        assert c["version_outcome"] == "correct"
        assert c["cve_scoring"].startswith("not measured") and c["expected_cves"] is None

    def test_only_cves_of_this_component_are_attributed_to_it(self) -> None:
        info = {"A": {"technology": "Apache HTTP Server"}, "N": {"technology": "nginx"}}
        entry = scoring.score_component(
            "apache_httpd", "2.4.49", "x", [{"id": "apache_httpd", "version": "2.4.49"}], info,
            scoring.Expected(frozenset({"A"})), NAMES,
        )  # fmt: skip
        assert entry["surfaced_cves"] == ["A"]

    def test_distro_markers(self) -> None:
        assert scoring.distro_risk({"headers": {"server": "Apache/2.4.52 (Ubuntu)"}}) is not None
        assert scoring.distro_risk({"headers": {"server": "Apache/2.4.57 (Debian)"}}) is not None
        assert (
            scoring.distro_risk({"headers": {"x-powered-by": "PHP/8.1.2-1ubuntu2.14"}}) is not None
        )
        assert scoring.distro_risk({"headers": {"server": "nginx/1.24.0"}}) is None
        assert scoring.distro_risk({}) is None

    def test_label_names_the_site_count(self) -> None:
        assert scoring.label(3) == "real sites, 3 sites, not a benchmark of arbitrary sites"
        assert scoring.label(1) == "real sites, 1 site, not a benchmark of arbitrary sites"

    def test_aggregate_counts_coverage_and_micro_scores(self) -> None:
        a = parsed(site_dict()).sites[0]
        b = parsed(site_dict(name="demo-b", url="https://b.example.test/")).sites[0]
        c = parsed(site_dict(name="demo-c", url="https://c.example.test/")).sites[0]
        good = scoring.score_site(
            a, {"headers": {"server": "Apache/2.4.52 (Ubuntu)"}}, [{"id": "apache_httpd", "version": "2.4.49"}],
            {"A": {"technology": "Apache HTTP Server"}}, {"apache_httpd": scoring.Expected(frozenset({"A", "B"}))}, NAMES,
        )  # fmt: skip
        hidden = scoring.score_site(
            b, {"headers": {}}, [{"id": "apache_httpd", "version": None}], {},
            {"apache_httpd": scoring.Expected(frozenset({"A"}))}, NAMES,
        )  # fmt: skip
        agg = scoring.aggregate(
            [good, hidden, scoring.not_scored(c, "skipped: robots.txt disallows")]
        )
        assert agg["sites_listed"] == 3 and agg["sites_scored"] == 2
        assert agg["sites_not_scored"] == {"demo-c": "skipped: robots.txt disallows"}
        assert (
            agg["version_outcomes"]["correct"] == 1 and agg["version_outcomes"]["not_observed"] == 1
        )
        assert agg["coverage_sites_exposing_a_version"] == {"sites": 1, "of": 2, "share": 0.5}
        assert (agg["micro"]["tp"], agg["micro"]["fp"], agg["micro"]["fn"]) == (1, 0, 1)
        assert agg["micro"]["precision"] == 1.0 and agg["micro"]["recall"] == 0.5
        assert agg["distro_backport_risk_sites"] == ["demo-a"]
        assert agg["label"] == "real sites, 3 sites, not a benchmark of arbitrary sites"

    def test_an_empty_run_has_no_invented_numbers(self) -> None:
        agg = scoring.aggregate([])
        assert agg["coverage_sites_exposing_a_version"] is None
        assert agg["micro"]["precision"] is None and agg["micro"]["recall"] is None


# --------------------------------------------------------------------------- end to end (synthetic)


@pytest.fixture
def run_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> runner.RunConfig:
    snapshots = tmp_path / "snapshots"
    synthetic_snapshot(snapshots)
    settings = make_settings(tmp_path)
    monkeypatch.setattr(runner, "settings_for", lambda _config: settings)
    return runner.RunConfig(
        source="real",
        provider="mock",
        snapshot_dir=snapshots,
        work_dir=tmp_path / "work",
        adversarial=False,
        baseline=False,
        log=lambda _m: None,
    )


class TestEndToEnd:
    def run(
        self, run_config: runner.RunConfig, sites: config.SitesFile, transport: Recorder, **kw: Any
    ) -> Any:
        return evaluate.evaluate(
            sites, "collector", config=run_config, transport=transport, pause=0, log=lambda _m: None,
            now=datetime(2026, 10, 16, tzinfo=UTC), **kw,
        )  # fmt: skip

    def test_a_site_with_a_readable_version_is_scored_against_the_oracle(
        self, run_config: runner.RunConfig
    ) -> None:
        sites = parsed(site_dict())
        results, telemetry = self.run(run_config, sites, Recorder())
        site = results["sites"][0]
        assert site["status"] == "scored" and site["components"][0]["version_outcome"] == "correct"
        scoring_ = site["components"][0]["cve_scoring"]
        assert (
            scoring_["tp"] == 2 and scoring_["fp"] == 0 and scoring_["fn"] == 0
        )  # CVE-2099-6001/6002
        assert results["label"] == "real sites, 1 site, not a benchmark of arbitrary sites"
        assert "PIPELINE TEST" in results["stamp"].upper()
        assert "a.example.test" in telemetry["demo-a"]["url"]
        assert results["run"]["collector_user_agent"].startswith("ThreatDrishtiAI-evaluation/1")
        assert "NOT consulted" in results["run"]["recon"]

    def test_a_robots_disallowed_site_is_listed_but_never_scored(
        self, run_config: runner.RunConfig
    ) -> None:
        sites = parsed(site_dict(), site_dict(name="demo-b", url="https://b.example.test/"))

        class Mixed(Recorder):
            def __call__(self, url: str, agent: str, timeout: float) -> collector.Response:
                if "b.example.test/robots.txt" in url:
                    self.calls.append((url, agent))
                    return collector.Response(200, [], b"User-agent: *\nDisallow: /\n")
                return super().__call__(url, agent, timeout)

        rec = Mixed()
        results, telemetry = self.run(run_config, sites, rec)
        assert [s["status"] for s in results["sites"]] == [
            "scored",
            "skipped: demo-b: robots.txt disallows this user agent for the page; the page was not requested",
        ]
        assert "demo-b" not in telemetry and results["aggregate"]["sites_scored"] == 1
        assert not any(u == "https://b.example.test/" for u, _ in rec.calls)

    def test_unavailable_oracle_data_is_not_measured(self, run_config: runner.RunConfig) -> None:
        sites = parsed(
            site_dict(
                true_components=[{"product": "jquery", "version": "9.9.9", "source_of_truth": "x"}]
            )
        )
        results, _ = self.run(run_config, sites, Recorder())
        comp_ = results["sites"][0]["components"][0]
        assert comp_["version_outcome"] == "missed" and comp_["expected_cves"] in (0, None)

    def test_apache_from_a_distribution_is_flagged(self, run_config: runner.RunConfig) -> None:
        class Ubuntu(Recorder):
            def __call__(self, url: str, agent: str, timeout: float) -> collector.Response:
                if url.endswith("robots.txt"):
                    return collector.Response(404, [], b"")
                self.calls.append((url, agent))
                return collector.Response(
                    200, [("Server", "Apache/2.4.49 (Ubuntu)")], b"<html></html>"
                )

        results, _ = self.run(run_config, parsed(site_dict()), Ubuntu())
        site = results["sites"][0]
        assert site["distro_backport_risk"]["sign"].startswith("server: Apache/2.4.49 (Ubuntu)")
        assert (
            "possible back-port false positives, unverified" in site["distro_backport_risk"]["note"]
        )
        assert results["aggregate"]["distro_backport_risk_sites"] == ["demo-a"]

    def test_outputs_are_written_with_labels(
        self, run_config: runner.RunConfig, tmp_path: Path
    ) -> None:
        results, telemetry = self.run(run_config, parsed(site_dict()), Recorder())
        out = evaluate.new_out_dir(
            datetime(2026, 10, 16, 9, 30, 5, tzinfo=UTC), root=tmp_path / "real-sites"
        )
        assert out.name == "20261016T093005Z"
        evaluate.write_outputs(results, telemetry, out, report.render_md)
        text = (out / "results.md").read_text(encoding="utf-8")
        assert "REAL SITES, 1 SITE, NOT A BENCHMARK OF ARBITRARY SITES" in text
        assert "PIPELINE TEST, NOT A MEASUREMENT OF LLM BEHAVIOUR" in text
        saved = json.loads((out / "telemetry" / "demo-a.json").read_text(encoding="utf-8"))
        assert (
            saved["_fixture"]["synthetic"] is False
            and "evaluation collector" in saved["_fixture"]["label"]
        )
        assert evaluate.latest_results(tmp_path / "real-sites") == out / "results.json"

    def test_export_source_uses_only_exported_files(
        self, run_config: runner.RunConfig, tmp_path: Path
    ) -> None:
        sites = parsed(site_dict())
        results, _ = evaluate.evaluate(
            sites, "export", config=run_config, export_dir=tmp_path / "none", log=lambda _m: None,
        )  # fmt: skip
        assert results["sites"][0]["status"].startswith("skipped: no exported telemetry")
        folder = tmp_path / "exp" / "a.example.test"
        folder.mkdir(parents=True)
        payload = {"url": "https://a.example.test/", "status_code": 200, "headers": {"server": "Apache/2.4.49 (Unix)"},
                   "script_urls": [], "dom_markers": [], "cookie_names": []}  # fmt: skip
        (folder / "telemetry.json").write_text(
            json.dumps({"_fixture": {}, "payload": payload}), encoding="utf-8"
        )
        results, _ = evaluate.evaluate(
            sites, "export", config=run_config, export_dir=tmp_path / "exp", log=lambda _m: None,
        )  # fmt: skip
        assert results["sites"][0]["components"][0]["version_outcome"] == "correct"
        assert results["run"]["collector_user_agent"] is None

    def test_exported_telemetry_for_another_host_is_ignored(self, tmp_path: Path) -> None:
        sites = parsed(site_dict())
        folder = tmp_path / "a.example.test"
        folder.mkdir()
        (folder / "telemetry.json").write_text(
            json.dumps({"payload": {"url": "https://evil.test/"}}), encoding="utf-8"
        )
        assert evaluate.load_exported(sites.sites[0], tmp_path) is None

    def test_the_cli_dry_run_makes_no_request(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        file = tmp_path / "sites.yaml"
        file.write_text(yaml.safe_dump({"sites": [site_dict()]}), encoding="utf-8")
        monkeypatch.setattr(
            collector, "http_transport", lambda *a: pytest.fail("a request was made")
        )
        assert run_real_sites.main(["--config", str(file), "--dry-run"]) == 0
        out = capsys.readouterr().out
        assert "at most 2 requests" in out and "no request was made" in out

    def test_a_live_provider_needs_explicit_permission(self) -> None:
        with pytest.raises(runner.BenchmarkError, match="allow-live-llm"):
            REAL_SETTINGS_FOR(runner.RunConfig(provider="gemini"))


# --------------------------------------------------------------------------- exporting captured telemetry


class TestExport:
    def add(self, engine: Any, url: str, **extra: Any) -> None:
        from sqlmodel import Session

        payload = {"url": url, "status_code": 200, "headers": {"server": "nginx"}, "script_urls": [],
                   "dom_markers": [], "cookie_names": [], **extra}  # fmt: skip
        with Session(engine) as session:
            session.add(
                AuditLog(
                    actor="extension", action="telemetry_received", detail={"telemetry": payload}
                )
            )
            session.add(
                AuditLog(
                    actor="system",
                    action="other",
                    detail={"telemetry": {"url": "https://zzz.test/"}},
                )
            )
            session.commit()

    def test_the_latest_capture_per_host_is_exported_with_a_label(
        self, engine: Any, tmp_path: Path
    ) -> None:
        self.add(engine, "https://a.example.test/", status_code=200)
        self.add(engine, "https://a.example.test/p", status_code=404)
        self.add(engine, "https://b.example.test:8443/")
        written = export_telemetry(engine, tmp_path, now=datetime(2026, 10, 16, tzinfo=UTC))
        assert [p.parent.name for p in written] == ["a.example.test", "b.example.test"]
        doc = json.loads(written[0].read_text(encoding="utf-8"))
        assert doc["payload"]["status_code"] == 404  # the later row
        meta = doc["_fixture"]
        assert (
            meta["synthetic"] is False
            and "exported from the local database on 2026-10-16" in meta["label"]
        )
        assert "zzz.test" not in json.dumps([p.read_text(encoding="utf-8") for p in written])

    def test_a_host_filter_and_an_empty_database(self, engine: Any, tmp_path: Path) -> None:
        assert export_telemetry(engine, tmp_path) == []
        self.add(engine, "https://a.example.test/")
        self.add(engine, "https://b.example.test/")
        assert [p.parent.name for p in export_telemetry(engine, tmp_path, ["B.example.test"])] == [
            "b.example.test"
        ]
        assert set(latest_by_host(engine)) == {"a.example.test", "b.example.test"}

    def test_exported_files_feed_the_evaluation(self, engine: Any, tmp_path: Path) -> None:
        self.add(engine, "https://a.example.test/")
        export_telemetry(engine, tmp_path)
        sites = parsed(site_dict())
        assert evaluate.load_exported(sites.sites[0], tmp_path) is not None


# --------------------------------------------------------------------------- safety


class TestSafety:
    FILES = sorted((EVALUATION / "realsites").glob("*.py")) + [EVALUATION / "run_real_sites.py"]

    @staticmethod
    def imports(path: Path) -> set[str]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        found |= {
            n.module
            for n in ast.walk(tree)
            if isinstance(n, ast.ImportFrom) and n.module and n.level == 0
        }
        return found

    def test_only_the_collector_touches_the_network_and_nothing_spawns_processes(self) -> None:
        network = {
            "socket",
            "http.client",
            "urllib.request",
            "ssl",
            "requests",
            "httpx",
            "aiohttp",
            "urllib3",
        }
        for path in self.FILES:
            found = self.imports(path)
            assert not found & {"subprocess", "multiprocessing", "pty"}, path.name
            if path.name != "collector.py":
                assert not found & network, f"{path.name} imports {found & network}"
            text = path.read_text(encoding="utf-8")
            assert "shell=True" not in text and "os.system" not in text, path.name

    def test_the_collector_has_one_get_and_no_other_verb(self) -> None:
        text = (EVALUATION / "realsites" / "collector.py").read_text(encoding="utf-8")
        assert text.count("connection.request(") == 1 and '"GET"' in text
        for verb in ('"POST"', '"PUT"', '"DELETE"', '"PATCH"', '"OPTIONS"', "body="):
            assert verb not in text
        assert "HEAD" not in text.replace("HEADERS", "")

    def test_the_backend_never_imports_the_evaluation_harness(self) -> None:
        for path in (REPO / "backend" / "app").rglob("*.py"):
            found = self.imports(path)
            assert not {
                i
                for i in found
                if i.split(".")[0] in ("realsites", "benchmark", "evaluation", "run_real_sites")
            }, path

    def test_the_export_command_reads_the_database_and_writes_files_only(self) -> None:
        found = self.imports(REPO / "backend" / "app" / "export_telemetry.py")
        assert not found & {"socket", "http.client", "urllib.request", "requests", "subprocess"}

    def test_the_site_cap_is_two_requests(self) -> None:
        assert collector.MAX_REQUESTS_PER_SITE == 2


# --------------------------------------------------------------------------- report and claims


class TestReportAndClaims:
    @pytest.fixture
    def results_root(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        import claims as script_claims  # the module `report.py` imports when run as a script
        from evaluation import claims

        monkeypatch.setattr(claims, "RESULTS_ROOT", tmp_path)
        monkeypatch.setattr(script_claims, "RESULTS_ROOT", tmp_path)
        return tmp_path

    def made(self, run_config: runner.RunConfig, root: Path) -> dict[str, Any]:
        results, telemetry = evaluate.evaluate(
            parsed(site_dict()),
            "collector",
            config=run_config,
            transport=Recorder(),
            pause=0,
            log=lambda _m: None,
            now=datetime(2026, 10, 16, tzinfo=UTC),
        )
        out = root / "real-sites" / "20261016T000000Z"
        evaluate.write_outputs(results, telemetry, out, report.render_md)
        return results

    def test_without_a_run_the_claim_says_not_measured(self, results_root: Path) -> None:
        from evaluation import claims

        value, status, why = claims.real_sites({})
        assert value == "not measured" and status == claims.NOT_MEASURED
        assert "real_sites.example.yaml" in why

    def test_with_a_run_the_claim_is_read_from_the_results_file_and_labelled(
        self, results_root: Path, run_config: runner.RunConfig
    ) -> None:
        from evaluation import claims

        self.made(run_config, results_root)
        value, status, scope = claims.real_sites({})
        assert status == claims.MEASURED
        assert "1 of 1 sites scored" in value and "1 correct" in value
        assert "real sites, 1 site, not a benchmark of arbitrary sites" in scope
        assert "pipeline test, not a measurement of LLM behaviour" in scope

    def test_the_claims_table_lists_the_real_site_claim(self) -> None:
        from evaluation import claims

        assert "C33" in {c.id for c in claims.CLAIMS}

    def test_the_markdown_report_carries_the_label_and_the_distro_flag(
        self, run_config: runner.RunConfig, results_root: Path
    ) -> None:
        results = self.made(run_config, results_root)
        text = report.render_md(results)
        assert "REAL SITES, 1 SITE, NOT A BENCHMARK OF ARBITRARY SITES" in text
        assert "## Per site" in text and "| demo-a |" in text
        assert "Coverage" in text and "Not measured" in text

    def test_the_report_generator_writes_a_labelled_real_sites_table(
        self, run_config: runner.RunConfig, results_root: Path, tmp_path: Path
    ) -> None:
        import report as evaluation_report

        self.made(run_config, results_root)
        out = tmp_path / "assets"
        evaluation_report.generate(EVALUATION / "results" / "fixture-mock", out)
        table = (out / "table_real_sites.md").read_text(encoding="utf-8")
        assert table.startswith("**real sites, 1 site, not a benchmark of arbitrary sites**")
        assert "| demo-a |" in table and (out / "table_real_sites.csv").is_file()

    def test_without_a_run_the_generator_writes_no_real_sites_table(
        self, results_root: Path, tmp_path: Path
    ) -> None:
        import report as evaluation_report

        out = tmp_path / "assets"
        evaluation_report.generate(EVALUATION / "results" / "fixture-mock", out)
        assert not (out / "table_real_sites.md").exists()

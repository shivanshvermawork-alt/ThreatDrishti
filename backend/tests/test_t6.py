"""T6, the optional distribution-packaged Apache: safety of its container definition, the rule that
its ground truth is never asserted, and the labelling of what the pipeline reports for it."""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "evaluation"))

import backport_check  # noqa: E402
import yaml  # noqa: E402
from benchmark import docker_ctl, docker_session, neutral, runner  # noqa: E402

T6_DIR = REPO / "evaluation" / "docker" / "t6"


@pytest.fixture(scope="module")
def compose() -> dict[str, Any]:
    return yaml.safe_load(docker_ctl.COMPOSE_FILE.read_text(encoding="utf-8"))


class TestContainerDefinition:
    def test_it_is_a_profile_so_it_is_never_started_by_default(
        self, compose: dict[str, Any]
    ) -> None:
        service = compose["services"]["t6"]
        assert service["profiles"] == [docker_ctl.BACKPORT_PROFILE]
        assert "t6" not in docker_ctl.compose_images()  # built, not pulled: no registry tag
        assert docker_ctl.build_bases() == {"t6": "ubuntu:22.04"}

    def test_loopback_only_and_nothing_privileged(self, compose: dict[str, Any]) -> None:
        service = compose["services"]["t6"]
        assert service["ports"] == ["127.0.0.1:18086:80"]
        for forbidden in ("privileged", "cap_add", "network_mode", "pid", "devices", "ipc", "user"):
            assert forbidden not in service
        assert "no-new-privileges:true" in service["security_opt"]
        assert "volumes" not in service  # nothing from the host is mounted

    def test_the_dockerfile_installs_the_distribution_package_and_nothing_else(self) -> None:
        text = (T6_DIR / "Dockerfile").read_text(encoding="utf-8")
        code = re.sub(r"#.*", "", text)
        assert re.search(r"^FROM ubuntu:22\.04$", code, re.MULTILINE)
        assert "apt-get install" in code and "apache2" in code
        for forbidden in ("curl", "wget", "ADD http", "git clone", "pip install", "--privileged"):
            assert forbidden not in code
        assert "USER" not in code or "root" not in code  # nothing special is asked for

    def test_the_default_run_does_not_know_t6(self) -> None:
        assert "T6" not in runner.DOCKER_PORTS
        assert backport_check.PORT == 18086 and backport_check.PORTS == {"T6": 18086}


class TestNoAssertedGroundTruth:
    def test_it_says_to_be_verified_and_asserts_no_cves(self) -> None:
        truth = json.loads((T6_DIR / "ground_truth_t6.json").read_text(encoding="utf-8"))
        assert truth["status"] == "to be verified against the distribution's security tracker"
        assert truth["expected_cves"] is None
        assert any("ubuntu.com/security" in t for t in truth["trackers"])
        assert not re.search(r"CVE-\d{4}-\d{4,}", json.dumps(truth)), "no CVE id may be asserted"

    def test_t6_is_not_in_the_scored_ground_truth(self) -> None:
        scored = json.loads((REPO / "evaluation" / "ground_truth.json").read_text(encoding="utf-8"))
        assert "T6" not in scored["targets"]


class FakeRun:
    surfaced = {
        "CVE-2022-0001": {
            "severity": "high",
            "technology": "Apache HTTP Server",
            "version": "2.4.52",
        },
        "CVE-2021-0002": {
            "severity": "critical",
            "technology": "Apache HTTP Server",
            "version": "2.4.52",
        },
    }
    agent = {
        "technologies": [{"id": "apache_httpd", "version": "2.4.52"}],
        "status": "completed",
        "stop_reason": "converged",
        "rounds": 2,
        "tool_calls": 4,
    }


TELEMETRY = {"headers": {"server": "Apache/2.4.52 (Ubuntu)"}, "status_code": 200}


class TestReporting:
    def results(self) -> dict[str, Any]:
        return backport_check.build_results(
            FakeRun(),  # type: ignore[arg-type]
            TELEMETRY,
            provider="mock",
            digest="sha256:" + "a" * 64,
            day="2026-10-15",
            started_at="2026-10-15T10:00:00+00:00",
        )

    def test_every_reported_cve_is_labelled_unverified_backport(self) -> None:
        results = self.results()
        assert results["reported_count"] == 2
        assert [c["cve_id"] for c in results["reported_cves"]] == ["CVE-2021-0002", "CVE-2022-0001"]
        assert {c["label"] for c in results["reported_cves"]} == {
            "possible back-port false positive, unverified"
        }

    def test_no_precision_or_recall_is_computed(self) -> None:
        results = self.results()
        text = json.dumps(results)
        assert "precision" not in results and "recall" not in results
        assert results["ground_truth"] == {
            "status": "to be verified against the distribution's security tracker",
            "expected_cves": None,
        }
        assert "NO ASSERTED GROUND TRUTH" in results["stamp"]
        assert any("precision and recall" in item for item in results["not_measured"])
        assert "true positive" not in text.lower()

    def test_a_mock_run_is_stamped_as_a_pipeline_test(self) -> None:
        assert "PIPELINE TEST, NOT A MEASUREMENT OF LLM BEHAVIOUR" in self.results()["stamp"]

    def test_the_markdown_says_how_to_verify_and_what_was_seen(self) -> None:
        text = backport_check.render_md(self.results())
        assert "Apache/2.4.52 (Ubuntu)" in text and "apache_httpd 2.4.52" in text
        assert "possible back-port false positive, unverified" in text
        assert "security tracker" in text and "Nothing is asserted from memory" in text

    def test_results_are_written_as_json_and_markdown(self, tmp_path: Path) -> None:
        backport_check.write_results(self.results(), tmp_path)
        saved = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
        assert saved["target"] == "T6" and (tmp_path / "results.md").is_file()


class TestSession:
    def test_the_backport_session_builds_and_names_the_profile(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[tuple[str, tuple[Any, ...]]] = []
        monkeypatch.setattr(
            docker_ctl, "docker_status", lambda: docker_ctl.DockerStatus(True, "docker server 29")
        )
        monkeypatch.setattr(docker_ctl, "pull", lambda *a: calls.append(("pull", a)))
        monkeypatch.setattr(docker_ctl, "up", lambda *a: calls.append(("up", a)))
        monkeypatch.setattr(docker_ctl, "down", lambda: calls.append(("down", ())))
        monkeypatch.setattr(docker_ctl, "image_digests", lambda profile=None: {"x-t6-1": "d"})
        monkeypatch.setattr(docker_session.telemetry_sim, "wait_until_ready", lambda *a, **k: None)
        with docker_session.running_targets(
            {"T6": 18086},
            log=lambda _m: None,
            services=("t6",),
            profile="backport",
            build=True,
        ) as digests:
            assert digests == {"x-t6-1": "d"}
        assert calls == [("up", (("t6",), "backport", True)), ("down", ())]  # no pull when building

    def test_the_command_line_needs_a_source_and_reports_docker_problems(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(SystemExit):
            backport_check.main([])

        def broken(*_a: Any, **_k: Any) -> Any:
            raise docker_ctl.DockerError("build failed", kind=docker_ctl.OTHER, hint="read the log")

        monkeypatch.setattr(backport_check.docker_session, "running_targets", broken)
        assert backport_check.main(["--source", "docker"]) == 3
        assert "What to do: read the log" in capsys.readouterr().err


class TestNeutralFixtures:
    def test_they_are_labelled_synthetic_and_contain_no_data(self, tmp_path: Path) -> None:
        folder = neutral.write(tmp_path, "T6", "localhost")
        for name in ("meta", "crtsh", "exposure"):
            document = json.loads((folder / f"{name}.json").read_text(encoding="utf-8"))
            assert document["_fixture"]["synthetic"] is True
            assert "no third-party index" in document["_fixture"]["note"]
        assert json.loads((folder / "crtsh.json").read_text(encoding="utf-8"))["response"] == []
        exposure = json.loads((folder / "exposure.json").read_text(encoding="utf-8"))["response"]
        assert exposure["vulns"] == [] and exposure["cpes"] == [] and exposure["ports"] == []

    def test_the_recon_loader_accepts_them(self, tmp_path: Path) -> None:
        from app.recon.fixtures import list_targets, load_fixture

        neutral.write(tmp_path, "X1", "example.test")
        assert list_targets(tmp_path) == ["X1"]
        assert load_fixture(tmp_path, "X1", "crtsh") == []


class TestSafety:
    def test_the_check_reaches_the_network_only_through_the_loopback_simulator(self) -> None:
        source = (REPO / "evaluation" / "backport_check.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        imported |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        assert not imported & {"socket", "http.client", "urllib.request", "requests", "subprocess"}
        assert source.count("telemetry_sim.fetch(") == 1
        assert 'f"http://127.0.0.1:{PORT}/"' in source

"""Docker mode: tag checking, friendly failures, readiness and clean-up. No Docker is needed:
every docker call is replaced by a fake (the real Docker is exercised by test_benchmark.py)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "evaluation"))

import run_benchmark  # noqa: E402
from benchmark import docker_ctl, docker_session, docker_tags, runner, telemetry_sim  # noqa: E402

DOCKER = REPO / "evaluation" / "docker"


def done(returncode: int = 0, out: str = "", err: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], returncode, out, err)


# --------------------------------------------------------------------------- one source of truth


class TestOneSourceOfTruth:
    def test_compose_ground_truth_and_spec_agree(self) -> None:
        images = docker_ctl.compose_images()
        truth = json.loads((REPO / "evaluation" / "ground_truth.json").read_text(encoding="utf-8"))
        spec = (REPO / "docs" / "SPEC.md").read_text(encoding="utf-8")
        for service, image in images.items():
            assert truth["targets"][service.upper()]["image"] == image, service
            assert f"`{image}`" in spec, f"{image} missing from docs/SPEC.md"

    def test_the_docker_readme_lists_every_compose_image(self) -> None:
        readme = (DOCKER / "README.md").read_text(encoding="utf-8")
        for image in set(docker_ctl.compose_images().values()):
            assert f"`{image}`" in readme or f"`{image}" in readme, image

    def test_the_committed_tag_check_covers_exactly_the_compose_images(self) -> None:
        doc = docker_tags.read()
        assert doc is not None, "run scripts\\check_docker_tags.ps1 and commit verified_tags.json"
        expected = docker_ctl.compose_images()
        expected.update({f"{n}-base": b for n, b in docker_ctl.build_bases().items()})
        assert {r["service"]: r["image"] for r in doc["images"]} == expected
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T[\d:]{8}\+00:00", doc["checked_at"])
        assert doc["all_found"] == all(r["status"] == "found" for r in doc["images"])


# --------------------------------------------------------------------------- tag checking


class FakeInspect:
    def __init__(self, existing: set[str], broken: set[str] | None = None) -> None:
        self.existing, self.broken, self.calls = existing, broken or set(), []

    def __call__(self, image: str) -> docker_ctl.ManifestResult:
        self.calls.append(image)
        if image in self.broken:
            return docker_ctl.ManifestResult(image, "error", "TLS handshake timeout")
        if image in self.existing:
            return docker_ctl.ManifestResult(image, "found", "manifest found")
        return docker_ctl.ManifestResult(image, "not_found", "no such manifest")


class TestManifestInspect:
    @pytest.mark.parametrize(
        ("code", "err", "status"),
        [
            (0, "", "found"),
            (1, "no such manifest: docker.io/library/tomcat:9.0.30", "not_found"),
            (1, "manifest unknown", "not_found"),
            (1, "error: TLS handshake timeout", "error"),
            (1, "", "error"),
        ],
    )
    def test_classification(self, code: int, err: str, status: str) -> None:
        run = lambda *_a, **_k: done(code, "", err)  # noqa: E731
        result = docker_ctl.manifest_inspect("x:1", run=run)
        assert result.status == status

    def test_a_timeout_is_an_error_not_a_crash(self) -> None:
        def run(*_a: Any, **_k: Any) -> Any:
            raise subprocess.TimeoutExpired("docker", 60)

        assert docker_ctl.manifest_inspect("x:1", run=run).status == "error"

    def test_the_command_is_a_fixed_argument_list(self) -> None:
        seen: list[list[str]] = []

        def run(args: list[str], **_k: Any) -> Any:
            seen.append(args)
            return done()

        docker_ctl.manifest_inspect("nginx:1.28.0", run=run)
        assert seen[0][1:] == ["manifest", "inspect", "nginx:1.28.0"]


class TestTagCheck:
    IMAGES = {"t1": "httpd:2.4.49", "t3": "tomcat:9.0.30"}

    def test_all_found(self) -> None:
        doc = docker_tags.check(self.IMAGES, FakeInspect(set(self.IMAGES.values())))
        assert doc["all_found"] and [r["status"] for r in doc["images"]] == ["found", "found"]
        table = docker_tags.render_table(doc)
        assert table.count("PASS") == 2 and "FAIL" not in table and "ALL TAGS FOUND" in table

    def test_a_missing_tomcat_tag_reports_which_suffixed_tags_exist(self) -> None:
        inspect = FakeInspect({"httpd:2.4.49", "tomcat:9.0.30-jdk8", "tomcat:9.0.30-jdk11"})
        doc = docker_tags.check(self.IMAGES, inspect)
        row = doc["images"][1]
        assert row["status"] == "not_found"
        assert row["suffixed_tags_that_exist"] == ["tomcat:9.0.30-jdk8", "tomcat:9.0.30-jdk11"]
        assert "tomcat:9.0.30-jdk8" in row["advice"] and "together" in row["advice"]
        table = docker_tags.render_table(doc)
        assert "FAIL" in table and "SOME TAGS WERE NOT FOUND" in table

    def test_no_suffix_exists_is_said_plainly_and_nothing_is_guessed(self) -> None:
        doc = docker_tags.check(self.IMAGES, FakeInspect({"httpd:2.4.49"}))
        row = doc["images"][1]
        assert row["suffixed_tags_that_exist"] == [] and "none of" in row["advice"]

    def test_only_tomcat_gets_suffix_probing(self) -> None:
        inspect = FakeInspect(set())
        docker_tags.check({"t1": "httpd:2.4.49"}, inspect)
        assert inspect.calls == ["httpd:2.4.49"]

    def test_a_registry_error_is_not_reported_as_a_missing_tag(self) -> None:
        doc = docker_tags.check({"t1": "httpd:2.4.49"}, FakeInspect(set(), {"httpd:2.4.49"}))
        assert doc["images"][0]["status"] == "error" and not doc["all_found"]
        assert "Try again" in doc["images"][0]["advice"]

    def test_the_file_is_written_with_the_date(self, tmp_path: Path) -> None:
        from datetime import UTC, datetime

        doc = docker_tags.check(
            {"t1": "httpd:2.4.49"},
            FakeInspect({"httpd:2.4.49"}),
            now=datetime(2026, 10, 16, 8, 30, tzinfo=UTC),
        )
        docker_tags.write(doc, tmp_path / "v.json")
        saved = json.loads((tmp_path / "v.json").read_text(encoding="utf-8"))
        assert saved["checked_at"] == "2026-10-16T08:30:00+00:00" and saved["images"][0]["image"]

    def test_the_cli_command_writes_the_file_and_sets_the_exit_code(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(docker_tags, "VERIFIED_FILE", tmp_path / "verified.json")
        monkeypatch.setattr(
            docker_ctl, "docker_status", lambda: docker_ctl.DockerStatus(True, "ok")
        )
        original = docker_tags.check

        def check_with_fakes() -> dict[str, Any]:
            return original(self.IMAGES, FakeInspect({"httpd:2.4.49"}))

        monkeypatch.setattr(docker_tags, "check", check_with_fakes)
        assert run_benchmark.main(["check-tags"]) == 1
        assert (tmp_path / "verified.json").is_file()
        assert "FAIL" in capsys.readouterr().out

    def test_the_cli_command_explains_when_docker_is_not_running(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(
            docker_ctl, "docker_status", lambda: docker_ctl.DockerStatus(False, "daemon is down")
        )
        assert run_benchmark.main(["check-tags"]) == 3
        err = capsys.readouterr().err
        assert "Docker is not running" in err and "start Docker Desktop" in err


# --------------------------------------------------------------------------- friendly errors


class TestClassify:
    @pytest.mark.parametrize(
        "text",
        [
            "Bind for 127.0.0.1:18081 failed: port is already allocated",
            "listen tcp 127.0.0.1:18081: bind: Only one usage of each socket address",
            "address already in use",
        ],
    )
    def test_port_busy(self, text: str) -> None:
        kind, hint = docker_ctl.classify("up", text)
        assert kind == docker_ctl.PORT_BUSY and "already in use" in hint
        assert "docker compose -p threatdrishti-bench down" in hint

    def test_the_busy_port_is_named(self) -> None:
        _, hint = docker_ctl.classify(
            "up", "Bind for 127.0.0.1:18083 failed: port is already allocated"
        )
        assert "18083" in hint

    def test_daemon_not_running(self) -> None:
        kind, hint = docker_ctl.classify(
            "up",
            "error during connect: open //./pipe/docker_engine: The system cannot find the file",
        )
        assert kind == docker_ctl.NOT_RUNNING and "Docker Desktop" in hint

    @pytest.mark.parametrize(
        ("text", "word"),
        [
            ("manifest for tomcat:9.0.30 not found: manifest unknown", "tag does not exist"),
            ("toomanyrequests: You have reached your pull rate limit", "pull limit"),
            ("dial tcp: lookup registry-1.docker.io: no such host", "internet"),
        ],
    )
    def test_pull_failures(self, text: str, word: str) -> None:
        kind, hint = docker_ctl.classify("pull", text)
        assert kind == docker_ctl.PULL_FAILED and word in hint
        if "tag" in word:
            assert "check_docker_tags.ps1" in hint

    def test_unknown_errors_have_no_invented_advice(self) -> None:
        assert docker_ctl.classify("up", "something odd") == (docker_ctl.OTHER, "")

    def test_a_failed_compose_command_becomes_a_docker_error_with_a_kind(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(docker_ctl.shutil, "which", lambda _n: "docker")
        run = lambda *_a, **_k: done(1, "", "port is already allocated")  # noqa: E731
        with pytest.raises(docker_ctl.DockerError) as info:
            docker_ctl._compose("up", "-d", run=run)
        assert info.value.kind == docker_ctl.PORT_BUSY and info.value.hint

    def test_a_compose_timeout_is_a_friendly_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(docker_ctl.shutil, "which", lambda _n: "docker")

        def run(*_a: Any, **_k: Any) -> Any:
            raise subprocess.TimeoutExpired("docker", 5)

        with pytest.raises(docker_ctl.DockerError) as info:
            docker_ctl._compose("pull", timeout=5, run=run)
        assert (
            info.value.kind == docker_ctl.PULL_FAILED
            and "restart Docker Desktop" in info.value.hint
        )

    def test_no_docker_on_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(docker_ctl.shutil, "which", lambda _n: None)
        with pytest.raises(docker_ctl.DockerError) as info:
            docker_ctl._compose("ps")
        assert info.value.kind == docker_ctl.NOT_RUNNING

    def test_explain_gives_what_happened_then_what_to_do(self) -> None:
        text = docker_session.explain(
            docker_ctl.DockerError("boom", kind=docker_ctl.PORT_BUSY, hint="close it")
        )
        assert text.startswith("A port is already in use.") and "What to do: close it" in text


# --------------------------------------------------------------------------- the session


class FakeDocker:
    """Records the order of docker steps; failures are injected per step."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, fail: dict[str, Exception] | None = None,
                 available: bool = True) -> None:  # fmt: skip
        self.steps: list[str] = []
        self.fail = fail or {}
        monkeypatch.setattr(
            docker_ctl,
            "docker_status",
            lambda: docker_ctl.DockerStatus(available, "docker server 29.0"),
        )
        for name in ("pull", "up", "down"):
            monkeypatch.setattr(docker_ctl, name, self.step(name))
        monkeypatch.setattr(docker_ctl, "image_digests", lambda: {"t1": "httpd:2.4.49 (id x)"})
        monkeypatch.setattr(
            docker_ctl,
            "container_states",
            lambda profile=None: {"t2": {"state": "exited", "exit_code": 1}},
        )
        monkeypatch.setattr(
            docker_ctl,
            "log_tail",
            lambda service, lines=8, profile=None: "nginx: [emerg] bad config",
        )

    def step(self, name: str) -> Any:
        def run() -> None:
            self.steps.append(name)
            if name in self.fail:
                raise self.fail[name]

        return run


PORTS = {"T1": 18081, "T2": 18082}


def ready(*_a: Any, **_k: Any) -> Any:
    return object()


class TestSession:
    def use(self, monkeypatch: pytest.MonkeyPatch, wait: Any = ready) -> None:
        monkeypatch.setattr(telemetry_sim, "wait_until_ready", wait)
        monkeypatch.setattr(docker_session.telemetry_sim, "wait_until_ready", wait)

    def go(self, **kw: Any) -> dict[str, str]:
        logs: list[str] = []
        with docker_session.running_targets(PORTS, log=logs.append, timeout=1, **kw) as digests:
            self.logs = logs
            return digests

    def test_success_pulls_starts_waits_and_always_stops(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeDocker(monkeypatch)
        self.use(monkeypatch)
        assert self.go() == {"t1": "httpd:2.4.49 (id x)"}
        assert fake.steps == ["pull", "up", "down"]

    def test_docker_not_running_starts_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = FakeDocker(monkeypatch, available=False)
        with pytest.raises(docker_ctl.DockerError) as info:
            self.go()
        assert info.value.kind == docker_ctl.NOT_RUNNING and fake.steps == []

    def test_a_failed_pull_starts_nothing_and_has_nothing_to_stop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        error = docker_ctl.DockerError(
            "pull exited 1", kind=docker_ctl.PULL_FAILED, hint="check tags"
        )
        fake = FakeDocker(monkeypatch, fail={"pull": error})
        with pytest.raises(docker_ctl.DockerError) as info:
            self.go()
        assert info.value.kind == docker_ctl.PULL_FAILED and fake.steps == ["pull"]

    def test_a_busy_port_still_cleans_up_what_started(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        error = docker_ctl.DockerError("bind failed", kind=docker_ctl.PORT_BUSY, hint="close it")
        fake = FakeDocker(monkeypatch, fail={"up": error})
        with pytest.raises(docker_ctl.DockerError) as info:
            self.go()
        assert info.value.kind == docker_ctl.PORT_BUSY and fake.steps == ["pull", "up", "down"]

    def test_an_unhealthy_container_is_reported_with_its_state_and_logs_then_stopped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def wait(url: str, seconds: float = 0, **_k: Any) -> Any:
            if ":18082" in url:
                raise telemetry_sim.SimError(f"{url} did not answer within {seconds:.0f}s")
            return object()

        fake = FakeDocker(monkeypatch)
        self.use(monkeypatch, wait)
        with pytest.raises(docker_ctl.DockerError) as info:
            self.go()
        error = info.value
        assert error.kind == docker_ctl.UNHEALTHY
        assert "T2" in str(error) and "exited" in str(error) and "bad config" in str(error)
        assert fake.steps == ["pull", "up", "down"]

    def test_keep_containers_leaves_them_running_and_says_how_to_stop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeDocker(monkeypatch)
        self.use(monkeypatch)
        self.go(keep=True)
        assert fake.steps == ["pull", "up"]
        assert any("docker compose -p threatdrishti-bench down" in line for line in self.logs)

    def test_ctrl_c_during_the_run_still_stops_the_containers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeDocker(monkeypatch)
        self.use(monkeypatch)
        with (
            pytest.raises(KeyboardInterrupt),
            docker_session.running_targets(PORTS, log=lambda _m: None, timeout=1),
        ):
            raise KeyboardInterrupt
        assert fake.steps == ["pull", "up", "down"]

    def test_a_failing_stop_is_a_warning_not_a_crash(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = FakeDocker(monkeypatch, fail={"down": docker_ctl.DockerError("cannot stop")})
        self.use(monkeypatch)
        self.go()
        assert fake.steps[-1] == "down" and any("warning" in line for line in self.logs)

    def test_readiness_waits_use_the_given_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: list[float] = []
        FakeDocker(monkeypatch)
        self.use(monkeypatch, lambda url, seconds=0, **_k: seen.append(seconds))
        with docker_session.running_targets(PORTS, log=lambda _m: None, timeout=7):
            pass
        assert seen == [7, 7]


class TestCli:
    def test_a_docker_failure_prints_what_to_do_and_returns_3(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        error = docker_ctl.DockerError(
            "port 18081 taken", kind=docker_ctl.PORT_BUSY, hint="close it"
        )

        def broken(*_a: Any, **_k: Any) -> Any:
            raise error

        monkeypatch.setattr(docker_session, "running_targets", broken)
        assert run_benchmark.main(["--source", "docker"]) == 3
        err = capsys.readouterr().err
        assert "A port is already in use" in err and "What to do: close it" in err
        assert "Traceback" not in err

    def test_the_ready_timeout_option_is_passed_on(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: dict[str, Any] = {}

        def capture(ports: Any, *, keep: bool, timeout: float, log: Any) -> Any:
            seen.update(keep=keep, timeout=timeout)
            raise docker_ctl.DockerError("stop here")

        monkeypatch.setattr(docker_session, "running_targets", capture)
        run_benchmark.main(["--source", "docker", "--ready-timeout", "12", "--keep-containers"])
        assert seen == {"keep": True, "timeout": 12.0}
        assert runner.DOCKER_PORTS  # the same map the compose file test checks


class TestDigests:
    def test_registry_digests_are_recorded_with_the_image_id(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(docker_ctl.shutil, "which", lambda _n: "docker")

        def run(args: list[str], **_k: Any) -> Any:
            if "images" in args:
                return done(
                    0,
                    json.dumps(
                        [
                            {
                                "ContainerName": "b-t1-1",
                                "Repository": "httpd",
                                "Tag": "2.4.49",
                                "ID": "sha256:abc",
                            }
                        ]
                    ),
                )
            if "inspect" in args:
                return done(0, json.dumps(["httpd@sha256:" + "d" * 64]))
            return done(1, "", "unexpected")

        digests = docker_ctl.image_digests(run=run)
        assert (
            digests["b-t1-1"] == f"httpd:2.4.49 (id sha256:abc; registry digest sha256:{'d' * 64})"
        )

    def test_an_image_without_a_registry_digest_says_unknown(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(docker_ctl.shutil, "which", lambda _n: "docker")
        run = lambda args, **_k: done(0, "[]")  # noqa: E731
        assert docker_ctl.repo_digest("local:1", run=run) is None

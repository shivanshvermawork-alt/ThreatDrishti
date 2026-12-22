"""Packaging files: local-only exposure, no secrets copied, launcher helpers behave."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packaging"))

pytestmark = pytest.mark.skipif(
    not (ROOT / "Dockerfile").exists(), reason="packaging files not present"
)


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


class TestDocker:
    def test_compose_publishes_only_on_loopback(self):
        compose = yaml.safe_load(read("docker-compose.yml"))
        ports = compose["services"]["backend"]["ports"]
        assert ports and all(str(p).startswith("127.0.0.1:") for p in ports)

    def test_compose_is_locked_down(self):
        service = yaml.safe_load(read("docker-compose.yml"))["services"]["backend"]
        assert service["read_only"] is True
        assert "ALL" in service["cap_drop"]
        assert "no-new-privileges:true" in service["security_opt"]

    def test_image_runs_as_a_non_root_user_and_copies_no_secrets(self):
        text = read("Dockerfile")
        assert re.search(r"^USER td$", text, re.MULTILINE)
        copies = re.findall(r"^COPY (.+)$", text, re.MULTILINE)
        assert copies
        for line in copies:
            assert ".env" not in line and ".api_token" not in line and ".db" not in line

    def test_dockerignore_keeps_secrets_and_databases_out(self):
        lines = {x.strip() for x in read(".dockerignore").splitlines()}
        assert {".env", ".api_token", "*.db", ".git"} <= lines

    def test_entrypoint_never_prints_a_token_or_secret(self):
        script = read("packaging/docker-entrypoint.sh")
        assert not re.search(r"echo[^\n]*(token|secret|key)", script, re.IGNORECASE)
        assert "set -eu" in script and "exec " in script

    def test_runtime_requirements_are_pinned_and_match_the_dev_pins(self):
        dev = dict(re.findall(r"^([A-Za-z0-9_.\[\]-]+)==(\S+)", read("requirements.txt"), re.M))
        runtime = re.findall(
            r"^([A-Za-z0-9_.\[\]-]+)==(\S+)", read("requirements-runtime.txt"), re.M
        )
        assert runtime
        for name, version in runtime:
            assert dev.get(name) == version, name
        names = {n.lower() for n, _ in runtime}
        assert not names & {"pytest", "ruff", "matplotlib"}


class TestLauncher:
    def test_data_dir_is_per_user_and_created(self, tmp_path, monkeypatch):
        import launcher

        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        folder = launcher.data_dir()
        assert folder == tmp_path / "threatdrishti" and folder.is_dir()

    def test_windows_data_dir_uses_localappdata(self, tmp_path, monkeypatch):
        import launcher

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
        assert launcher.data_dir() == tmp_path / "ThreatDrishti"

    def test_environment_gets_a_persistent_jwt_secret_and_local_paths(self, tmp_path, monkeypatch):
        import launcher

        for name in ("JWT_SECRET", "DATABASE_URL", "API_TOKEN_FILE", "RECON_MODE"):
            monkeypatch.delenv(name, raising=False)
        launcher.configure_environment(tmp_path)
        import os

        first = os.environ["JWT_SECRET"]
        assert len(first) >= 32 and (tmp_path / ".jwt_secret").read_text().strip() == first
        monkeypatch.delenv("JWT_SECRET")
        launcher.configure_environment(tmp_path)
        assert os.environ["JWT_SECRET"] == first
        assert os.environ["DATABASE_URL"].startswith("sqlite:///")
        assert os.environ["API_TOKEN_FILE"].startswith(str(tmp_path))

    def test_environment_respects_a_secret_the_user_set(self, tmp_path, monkeypatch):
        import launcher

        monkeypatch.setenv("JWT_SECRET", "x" * 40)
        launcher.configure_environment(tmp_path)
        assert not (tmp_path / ".jwt_secret").exists()

    def test_health_is_none_when_nothing_listens(self):
        import launcher

        assert launcher.health(1, timeout=0.2) is None

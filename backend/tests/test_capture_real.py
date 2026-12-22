"""Real-telemetry capture and the fixture-versus-real document (files and fakes only)."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "evaluation"))

import capture_real  # noqa: E402
from benchmark import docker_ctl, fixture_diff, telemetry_sim  # noqa: E402

FIXTURE = {
    "status_code": 200,
    "headers": {"server": "nginx", "content-type": "text/html; charset=UTF-8", "etag": "W/1"},
    "script_urls": [
        "http://t4.staging.example.test/assets/js/jquery-3.4.1.min.js",
        "https://cdn.example.com/lib.js",
    ],
    "dom_markers": ["title=Static demo"],
    "cookie_names": ["JSESSIONID"],
    "remote_ip": "10.20.0.14",
    "url": "http://t4.staging.example.test/",
}
REAL = {
    "status_code": 200,
    "headers": {"server": "nginx", "content-type": "text/html", "last-modified": "x"},
    "script_urls": ["http://127.0.0.1:18084/assets/js/jquery-3.4.1.min.js"],
    "dom_markers": ["h3=Static demo"],
    "cookie_names": [],
    "remote_ip": "127.0.0.1",
    "url": "http://127.0.0.1:18084/",
}


class TestCompare:
    def test_lists_exactly_what_differs(self) -> None:
        diff = fixture_diff.compare(FIXTURE, REAL)
        assert diff["headers_only_in_fixture"] == ["etag"]
        assert diff["headers_only_in_real"] == ["last-modified"]
        assert diff["headers_different_value"] == {
            "content-type": {"fixture": "text/html; charset=UTF-8", "real": "text/html"}
        }
        assert diff["headers_identical"] == ["server"]
        assert diff["scripts_only_in_fixture"] == ["https://cdn.example.com/lib.js"]
        assert diff["scripts_only_in_real"] == []
        assert diff["scripts_in_both"] == ["/assets/js/jquery-3.4.1.min.js"]  # the host is ignored
        assert diff["markers_only_in_real"] == ["h3=Static demo"]
        assert diff["markers_only_in_fixture"] == ["title=Static demo"]
        assert diff["cookies_only_in_fixture"] == ["JSESSIONID"]

    def test_identical_payloads_have_no_differences(self) -> None:
        assert fixture_diff.difference_count(fixture_diff.compare(REAL, REAL)) == 0

    def test_the_expected_host_and_time_fields_are_not_counted(self) -> None:
        other = {**REAL, "remote_ip": "10.0.0.1", "url": "http://t1.staging.example.test/"}
        assert fixture_diff.difference_count(fixture_diff.compare(other, REAL)) == 0

    def test_a_different_status_code_counts(self) -> None:
        diff = fixture_diff.compare({**REAL, "status_code": 404}, REAL)
        assert fixture_diff.difference_count(diff) == 1

    def test_the_markdown_states_facts_and_marks_a_missing_capture(self) -> None:
        entry = {
            "target": "T4",
            "image": "nginx:1.28.0",
            "label": "captured from local Docker container, real server response, 2026-10-15, "
            "image nginx:1.28.0@sha256:abc",
            "real": REAL,
            "fixture": FIXTURE,
            "raw_header_names": ["Server", "Date"],
            "diff": fixture_diff.compare(FIXTURE, REAL),
        }
        text = fixture_diff.render_markdown([entry], note_missing=["T1"])
        assert "## T4" in text and "`etag`" in text and "Not captured: T1." in text
        assert "real server response, 2026-10-15" in text and "Not kept: `Date`" in text
        assert "Nothing has been captured yet" in fixture_diff.render_markdown([])


class TestSavedCaptures:
    def test_the_label_names_source_date_and_digest(self) -> None:
        label = capture_real.label_for("httpd:2.4.49", "sha256:" + "a" * 64, "2026-10-15")
        assert label.startswith(
            "captured from local Docker container, real server response, 2026-10-15"
        )
        assert "httpd:2.4.49@sha256:" in label

    def test_a_capture_round_trips_in_the_extension_format(self, tmp_path: Path) -> None:
        file = capture_real.save_capture(
            "T4",
            dict(REAL),
            ["Server", "Date"],
            image="nginx:1.28.0",
            digest="sha256:" + "b" * 64,
            day="2026-10-15",
            directory=tmp_path,
        )
        data = json.loads(file.read_text(encoding="utf-8"))
        meta = data["_fixture"]
        assert meta["synthetic"] is False and "real server response" in meta["label"]
        assert data["payload"] == REAL and meta["raw_header_names"] == ["Server", "Date"]

    def test_the_digest_is_taken_from_the_right_container(self) -> None:
        digests = {
            "threatdrishti-bench-t1-1": f"httpd:2.4.49 (id sha256:{'1' * 64}; "
            f"registry digest sha256:{'2' * 64})",
            "threatdrishti-bench-t4-1": f"nginx:1.28.0 (id sha256:{'3' * 64}; "
            "registry digest unknown)",
        }
        assert capture_real.digest_for("T1", digests) == "sha256:" + "2" * 64
        assert capture_real.digest_for("T4", digests) == "sha256:" + "3" * 64
        assert capture_real.digest_for("T2", digests) == "digest unknown"

    def test_capture_makes_exactly_one_get_per_container(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        urls: list[str] = []

        def fake_fetch(url: str, **_k: Any) -> telemetry_sim.Fetched:
            urls.append(url)
            return telemetry_sim.Fetched(
                url, 200, [("Server", "nginx"), ("Date", "x")], "<title>t</title>", "127.0.0.1"
            )

        monkeypatch.setattr(telemetry_sim, "fetch", fake_fetch)
        saved = capture_real.capture(["T4", "T5"], {}, directory=tmp_path)
        assert saved == ["T4", "T5"]
        assert urls == ["http://127.0.0.1:18084/", "http://127.0.0.1:18085/"]
        assert (tmp_path / "T4" / "telemetry.json").is_file()

    def test_unknown_targets_and_missing_source_are_refused(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert capture_real.main(["--source", "docker", "--targets", "T9"]) == 2
        assert "unknown target" in capsys.readouterr().err
        with pytest.raises(SystemExit):
            capture_real.main([])

    def test_a_docker_failure_is_friendly(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def broken(*_a: Any, **_k: Any) -> Any:
            raise docker_ctl.DockerError(
                "daemon is down", kind=docker_ctl.NOT_RUNNING, hint="start it"
            )

        monkeypatch.setattr(capture_real.docker_session, "running_targets", broken)
        assert capture_real.main(["--source", "docker"]) == 3
        assert "What to do: start it" in capsys.readouterr().err


class TestCommittedFiles:
    def test_every_committed_capture_is_labelled_real_with_a_digest(self) -> None:
        files = sorted(capture_real.REAL_DIR.glob("*/telemetry.json"))
        if not files:
            pytest.skip("no real captures committed yet")
        for file in files:
            meta = json.loads(file.read_text(encoding="utf-8"))["_fixture"]
            assert meta["synthetic"] is False
            assert meta["label"].startswith(
                "captured from local Docker container, real server response, "
            )
            assert meta["captured_on"] in meta["label"] and meta["image"] in meta["label"]
            assert "@sha256:" in meta["label"] or "digest unknown" in meta["label"]

    def test_the_fixtures_are_still_labelled_synthetic(self) -> None:
        for file in sorted(capture_real.FIXTURES_DIR.glob("T*/telemetry.json")):
            assert json.loads(file.read_text(encoding="utf-8"))["_fixture"]["synthetic"] is True

    def test_the_committed_document_is_exactly_what_the_files_render(self) -> None:
        entries, missing = capture_real.load_entries()
        expected = fixture_diff.render_markdown(entries, note_missing=missing or None)
        actual = capture_real.DOC.read_text(encoding="utf-8")
        assert actual.replace("\r\n", "\n") == expected.replace("\r\n", "\n"), (
            "docs/FIXTURE_VS_REAL.md is stale: run python -m evaluation.capture_real --diff-only"
        )


class TestSafety:
    SOURCE = (REPO / "evaluation" / "capture_real.py").read_text(encoding="utf-8")

    def test_it_reaches_the_network_only_through_the_loopback_simulator(self) -> None:
        tree = ast.parse(self.SOURCE)
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        imported |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        banned = {"socket", "http.client", "urllib.request", "requests", "httpx", "aiohttp"}
        assert not imported & (banned | {"subprocess", "ssl"})
        assert self.SOURCE.count("telemetry_sim.fetch(") == 1
        assert 'f"http://127.0.0.1:{PORTS[target]}/"' in self.SOURCE

    def test_the_simulator_refuses_a_non_loopback_url(self) -> None:
        with pytest.raises(telemetry_sim.SimError):
            telemetry_sim.fetch("http://example.com/")

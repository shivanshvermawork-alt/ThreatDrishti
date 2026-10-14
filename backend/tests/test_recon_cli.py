"""python -m app.recon: list, fingerprint (offline) and record (live; mocked here)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import httpx
import pytest

from app.clients.crtsh_client import CrtShClient
from app.clients.shodan_client import ShodanClient
from app.recon import cli
from app.recon.fixtures import DEFAULT_FIXTURES_DIR


@pytest.fixture
def fixtures(tmp_path: Path) -> Path:
    target = tmp_path / "fixtures"
    shutil.copytree(DEFAULT_FIXTURES_DIR / "T1", target / "T1")
    return target


def test_list_and_fingerprint(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert all(f"T{i}" in out for i in range(1, 6))
    assert cli.main(["fingerprint", "T3"]) == 0
    out = capsys.readouterr().out
    assert "Apache Tomcat" in out and "9.0.30" in out


def test_fingerprint_of_a_versionless_target_says_so(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["fingerprint", "T5"]) == 0
    out = capsys.readouterr().out
    assert "no version in the evidence" in out and "3.7.1" in out


def test_unknown_target_is_a_clean_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["fingerprint", "T9"]) == 2
    assert "not found" in capsys.readouterr().err


def patch_clients(monkeypatch: pytest.MonkeyPatch, seen: list[str]) -> None:
    def crt_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(
            200,
            json=[
                {
                    "id": 1,
                    "common_name": "t1.staging.example.test",
                    "name_value": "t1.staging.example.test",
                }
            ],
        )

    def shodan_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(
            200, json={"ip": "93.184.216.34", "ports": [80], "cpes": [], "vulns": []}
        )

    monkeypatch.setattr(
        cli, "CrtShClient", lambda: CrtShClient(transport=httpx.MockTransport(crt_handler))
    )
    monkeypatch.setattr(
        cli,
        "ShodanClient",
        lambda *a: ShodanClient(*a, transport=httpx.MockTransport(shodan_handler)),
    )


def test_record_replaces_crtsh_keeps_a_backup_and_skips_a_private_ip(
    fixtures: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[str] = []
    patch_clients(monkeypatch, seen)
    status = cli.main(["--fixtures-dir", str(fixtures), "record", "T1"])
    captured = capsys.readouterr()
    assert status == 1  # the private IP could not be recorded
    assert "private/reserved" in captured.err
    assert seen == ["crt.sh"]  # nothing was sent for the private address
    wrapper = json.loads((fixtures / "T1" / "crtsh.json").read_text(encoding="utf-8"))
    assert wrapper["_fixture"]["synthetic"] is False and wrapper["_fixture"]["source"] == "crt.sh"
    assert (fixtures / "T1" / "crtsh.json.bak").exists()
    original = json.loads((fixtures / "T1" / "crtsh.json.bak").read_text(encoding="utf-8"))
    assert original["_fixture"]["synthetic"] is True
    # the synthetic exposure fixture is untouched
    kept = json.loads((fixtures / "T1" / "exposure.json").read_text(encoding="utf-8"))
    assert kept["_fixture"]["synthetic"] is True


def test_record_exposure_for_a_public_ip_in_scope(
    fixtures: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    meta_path = fixtures / "T1" / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["meta"]["ip"] = "93.184.216.34"
    meta["meta"]["scope"]["allowed_cidrs"].append("93.184.216.0/24")
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    seen: list[str] = []
    patch_clients(monkeypatch, seen)
    assert cli.main(["--fixtures-dir", str(fixtures), "record", "T1"]) == 0
    assert seen == ["crt.sh", "internetdb.shodan.io"]
    wrapper = json.loads((fixtures / "T1" / "exposure.json").read_text(encoding="utf-8"))
    assert wrapper["_fixture"]["synthetic"] is False
    assert wrapper["response"]["ports"] == [80]


def test_record_refuses_out_of_scope_domains_and_ips(
    fixtures: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[str] = []
    patch_clients(monkeypatch, seen)
    status = cli.main(
        [
            "--fixtures-dir",
            str(fixtures),
            "record",
            "T1",
            "--domain",
            "evil.example",
            "--ip",
            "8.8.8.8",
        ]
    )
    assert status == 1 and seen == []
    assert capsys.readouterr().err.count("not in the target's scope") == 2

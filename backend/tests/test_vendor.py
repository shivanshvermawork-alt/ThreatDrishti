"""The vendored real libraries of the Docker targets T4 and T5 (files are read from disk)."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "evaluation"))

from benchmark import vendor  # noqa: E402

DOCKER = REPO / "evaluation" / "docker"
TRUTH = REPO / "evaluation" / "ground_truth.json"


class TestVendoredFiles:
    def test_every_file_matches_its_hash_size_and_banner(self) -> None:
        assert vendor.verify() == []

    def test_the_manifest_names_the_official_npm_packages(self) -> None:
        manifest = vendor.load_manifest()
        assert {e["package"] for e in manifest["files"]} == {"jquery", "bootstrap"}
        for entry in manifest["files"]:
            assert entry["source"].startswith("npm registry tarball ")
            assert re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
            assert re.fullmatch(r"[0-9a-f]{40}", entry["tarball_sha1"])
            assert entry["tarball_integrity"].startswith("sha512-")

    def test_these_are_the_real_libraries_not_stand_ins(self) -> None:
        for entry in vendor.load_manifest()["files"]:
            data = (DOCKER / entry["path"]).read_bytes()
            assert len(data) > 30_000, f"{entry['path']} is far too small to be the real library"
            assert b"STAND-IN" not in data

    def test_a_changed_byte_is_reported(self, tmp_path: Path) -> None:
        manifest = vendor.load_manifest()
        for entry in manifest["files"]:
            target = tmp_path / entry["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((DOCKER / entry["path"]).read_bytes())
        first = tmp_path / manifest["files"][0]["path"]
        first.write_bytes(first.read_bytes() + b"\n/* tampered */")
        (tmp_path / manifest["files"][1]["path"]).unlink()
        problems = vendor.verify(base=tmp_path)
        assert any("sha256" in p for p in problems) and any("missing" in p for p in problems)

    def test_the_hash_is_not_a_placeholder(self) -> None:
        entry = vendor.load_manifest()["files"][0]
        data = (DOCKER / entry["path"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"]


class TestPagesAndGroundTruth:
    @pytest.mark.parametrize("target", ["t4", "t5"])
    def test_every_script_a_page_loads_is_a_vendored_file(self, target: str) -> None:
        html = (DOCKER / target / "html" / "index.html").read_text(encoding="utf-8")
        sources = re.findall(r'<script src="([^"]+)"', html)
        assert sources
        known = vendor.versions_by_path()
        for source in sources:
            assert not source.startswith("http"), f"{target} loads {source} from the internet"
            assert f"{target}/html/{source}" in known, f"{source} is not in the vendor manifest"

    def test_ground_truth_versions_are_the_vendored_versions(self) -> None:
        truth = json.loads(TRUTH.read_text(encoding="utf-8"))["targets"]
        known = vendor.versions_by_path()
        for target in ("t4", "t5"):
            html = (DOCKER / target / "html" / "index.html").read_text(encoding="utf-8")
            served = {
                known[f"{target}/html/{s}"] for s in re.findall(r'<script src="([^"]+)"', html)
            }
            components = {
                c["label"].split()[0].lower(): c["version"]
                for c in truth[target.upper()]["components"]
                if c["observable"]
            }
            assert {(p, components[p]) for p, _ in served} == served, target
            assert set(components) == {p for p, _ in served}, target

    def test_the_fixture_telemetry_names_the_same_script_files(self) -> None:
        telemetry = json.loads(
            (REPO / "evaluation" / "fixtures" / "T4" / "telemetry.json").read_text(encoding="utf-8")
        )["payload"]
        names = {u.rsplit("/", 1)[-1] for u in telemetry["script_urls"]}
        assert names == {"jquery-3.4.1.min.js", "bootstrap-3.3.7.min.js"}
        assert all(not u.startswith("https://cdn") for u in telemetry["script_urls"])

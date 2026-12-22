"""Retire.js script-URL detection: correct ranges, no invented versions, safe inputs."""

from __future__ import annotations

import asyncio
import json
import re
import time

import pytest

from app.recon import retire_js
from app.recon.retire_js import Advisory, affects, detect_js_libraries


def _adv(low: str | None, high: str | None) -> Advisory:
    return Advisory("medium", ("CVE-2020-0001",), None, "x", low, high)


class TestRange:
    def test_below_is_exclusive_and_at_or_above_is_inclusive(self):
        adv = _adv("1.4.0", "1.12.0")
        assert affects(adv, "1.4.0")
        assert affects(adv, "1.11.3")
        assert not affects(adv, "1.12.0")
        assert not affects(adv, "1.3.9")

    def test_open_lower_bound(self):
        assert affects(_adv(None, "1.6.3"), "1.2.0")
        assert not affects(_adv(None, "1.6.3"), "1.6.3")

    def test_release_is_not_below_its_own_prerelease(self):
        assert not affects(_adv(None, "1.9.0b1"), "1.9.0")

    def test_no_bounds_means_no_claim(self):
        assert not affects(_adv(None, None), "1.0.0")

    def test_unorderable_version_is_never_affected(self):
        assert not affects(_adv(None, "2.0.0"), "not-a-version")


class TestDetection:
    def test_jquery_341_gets_its_two_advisories(self):
        found = detect_js_libraries(["https://code.jquery.com/jquery-3.4.1.min.js"])
        assert [(d.library, d.version) for d in found] == [("jquery", "3.4.1")]
        assert {"CVE-2020-11022", "CVE-2020-11023"} <= set(found[0].cves)
        assert "CVE-2011-4969" not in found[0].cves  # fixed long before 3.4.1

    def test_patched_version_has_no_advisories_for_old_issues(self):
        found = detect_js_libraries(["https://code.jquery.com/jquery-3.7.1.min.js"])
        assert found and not [a for a in found[0].advisories if "CVE-2020-11022" in a.cves]

    def test_no_version_in_the_url_means_no_detection(self):
        urls = [
            "https://code.jquery.com/jquery.min.js",
            "/js/bootstrap.min.js",
            "https://www.google-analytics.com/analytics.js",
        ]
        assert detect_js_libraries(urls) == []

    def test_query_string_is_not_read_as_a_version(self):
        assert detect_js_libraries(["/js/jquery.min.js?ver=3.6.0"]) == []

    def test_cdn_shapes(self):
        urls = [
            "https://cdn.jsdelivr.net/npm/bootstrap@3.3.7/dist/js/bootstrap.min.js",
            "https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.18.1/moment.min.js",
            "https://ajax.googleapis.com/ajax/libs/angularjs/1.6.9/angular.min.js",
        ]
        got = {(d.library, d.version) for d in detect_js_libraries(urls)}
        assert got == {("bootstrap", "3.3.7"), ("moment.js", "2.18.1"), ("angularjs", "1.6.9")}

    def test_same_library_and_version_twice_is_one_detection(self):
        url = "https://code.jquery.com/jquery-3.4.1.min.js"
        assert len(detect_js_libraries([url, url])) == 1

    def test_two_versions_of_one_library_are_both_reported(self):
        urls = ["/a/jquery-1.12.4.js", "/b/jquery-3.4.1.js"]
        assert [d.version for d in detect_js_libraries(urls)] == ["1.12.4", "3.4.1"]

    @pytest.mark.parametrize("bad", [None, 5, "x", {"a": 1}, [None, 3, ""]])
    def test_junk_input_never_raises(self, bad):
        assert detect_js_libraries(bad) == []


class TestSafety:
    def test_every_pattern_survives_hostile_strings_quickly(self):
        hostile = [
            "/" + "1." * 600 + "x" * 300,
            "a" * 1024,
            "/jquery-" + "9" * 1000 + ".js",
            "/".join(["jquery@1.2.3"] * 80),
        ]
        start = time.perf_counter()
        for text in hostile:
            detect_js_libraries([text])
        assert time.perf_counter() - start < 2.0

    def test_url_and_count_are_capped(self):
        urls = [f"/x/jquery-1.{i}.0.js" for i in range(500)]
        assert len(detect_js_libraries(urls)) <= retire_js.MAX_SCRIPTS

    def test_the_data_file_is_well_formed(self):
        data = json.loads(retire_js.DATA_PATH.read_text(encoding="utf-8"))
        assert data["libraries"] and "Apache-2.0" in data["source"]
        for name, entry in data["libraries"].items():
            assert entry["patterns"], name
            for adv in entry["advisories"]:
                assert all(re.fullmatch(r"CVE-\d{4}-\d{4,7}", c) for c in adv["cve"]), name

    def test_every_pattern_compiles_and_captures_a_version(self):
        libs = retire_js.load_library_data()
        assert len(libs) >= 50
        for lib in libs:
            for pattern in lib.patterns:
                assert "version" in pattern.groupindex, (lib.name, pattern.pattern)


class TestToolOutput:
    def test_fingerprint_tool_reports_js_libraries_as_unverified(self):
        from app.tools.fingerprint_technologies import FingerprintInput, fingerprint_technologies

        out = asyncio.run(
            fingerprint_technologies(
                FingerprintInput(
                    url="http://shop.test/",
                    script_urls=["https://code.jquery.com/jquery-3.4.1.min.js"],
                )
            )
        )
        assert out.js_libraries and out.js_libraries[0].verified is False
        assert out.js_libraries[0].library == "jquery"

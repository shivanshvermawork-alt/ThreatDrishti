"""Head-to-head scoring and the Wappalyzer-format reader (synthetic rules, nothing downloaded)."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "evaluation"))

import headtohead as h  # noqa: E402
import wappalyzer_lite as w  # noqa: E402

TECHS = {
    "jQuery": {
        "scriptSrc": ["jquery[.-]([\\d.]+)(?:\\.min)?\\.js\\;version:\\1", "jquery\\.js"],
        "cookies": {"jqsess": "[a-z]+"},
    },
    "Apache HTTP Server": {"headers": {"Server": "Apache(?:/([\\d.]+))?\\;version:\\1"}},
    "Nginx": {"headers": {"Server": "nginx(?:/([\\d.]+))?\\;version:\\1"}},
    "Fixed": {"headers": {"X-Fixed": "yes\\;version:2.0"}},
    "Ternary": {"headers": {"X-T": "(a)?\\;version:\\1?found:none"}},
    "HtmlOnly": {"html": ["<div id=x>"]},
}


@pytest.fixture
def engine():
    return w.Engine(TECHS)


class TestWappalyzerReader:
    def test_header_and_script_versions(self, engine):
        found = {
            r.name: r.version
            for r in engine.detect(
                {"Server": "Apache/2.4.49 (Unix)"}, ["https://x.test/jquery-3.4.1.min.js"], []
            )
        }
        assert found["Apache HTTP Server"] == "2.4.49"
        assert found["jQuery"] == "3.4.1"

    def test_no_version_when_pattern_has_none(self, engine):
        found = {
            r.name: r.version for r in engine.detect({"server": "Apache"}, ["/a/jquery.js"], [])
        }
        assert found["Apache HTTP Server"] is None
        assert found["jQuery"] is None

    def test_fixed_and_ternary_versions(self, engine):
        found = {r.name: r.version for r in engine.detect({"X-Fixed": "yes", "X-T": "a"}, [], [])}
        assert found["Fixed"] == "2.0"
        assert found["Ternary"] == "found"

    def test_cookie_rules_that_need_a_value_are_counted_not_guessed(self, engine):
        assert not [r for r in engine.detect({}, [], ["jqsess"]) if r.name == "jQuery"]
        assert engine.unusable_cookie_rules == 1

    def test_body_rules_are_counted_as_skipped(self, engine):
        assert engine.count_skipped() == 1

    def test_hostile_pattern_and_junk_do_not_raise(self):
        bad = w.Engine({"Bad": {"scriptSrc": ["(unclosed"], "headers": {"S": 5}}})
        assert bad.detect({"S": "x"}, ["a" * 5000], []) == []


class TestClassify:
    @pytest.mark.parametrize(
        ("claims", "true", "expect"),
        [
            ({"nginx": "1.18.0"}, "1.18.0", "correct"),
            ({"nginx": "v1.18.0"}, "1.18.0", "correct"),
            ({"nginx": "1.19.0"}, "1.18.0", "wrong"),
            ({"nginx": None}, "1.18.0", "not_observed"),
            ({}, "1.18.0", "missed"),
            ({"nginx": None}, None, "unknown_correct"),
            ({"nginx": "1.18.0"}, None, "unverifiable"),
        ],
    )
    def test_outcomes(self, claims, true, expect):
        assert h.classify(claims, "nginx", true) == expect


def _site(name, headers, scripts, components):
    return {
        "name": name,
        "url": f"http://{name}.test/",
        "telemetry": {
            "headers": headers,
            "script_urls": scripts,
            "dom_markers": [],
            "cookie_names": [],
        },
        "components": components,
    }


class TestEvaluate:
    def test_retire_adds_versions_the_project_rules_miss(self):
        sites = [
            _site(
                "a",
                {"server": "nginx/1.18.0"},
                ["https://cdn.jsdelivr.net/npm/lodash@4.17.4/lodash.js"],
                [
                    {"product": "nginx", "version": "1.18.0"},
                    {"product": "lodash", "version": "4.17.4"},
                ],
            )
        ]
        result = h.evaluate(
            sites, {"project": h.run_project, "project+retire": h.run_project_retire}
        )
        assert result["detectors"]["project+retire"]["version_correct"]["k"] == 2
        assert result["detectors"]["project"]["version_correct"]["k"] <= 2
        assert result["detectors"]["project+retire"]["version_wrong"] == 0

    def test_wrong_version_is_counted_and_extra_detections_are_unlabelled(self):
        sites = [
            _site("a", {"server": "nginx/1.19.0"}, [], [{"product": "nginx", "version": "1.18.0"}])
        ]
        result = h.evaluate(sites, {"project": h.run_project})
        d = result["detectors"]["project"]
        assert d["version_wrong"] == 1 and d["version_correct"]["k"] == 0
        assert d["unlabelled_detections"] == 0

    def test_wappalyzer_names_map_to_project_ids(self):
        eng = w.Engine(TECHS)
        run = h.make_wappalyzer(eng, {"apache_httpd", "nginx"})
        claims = run(
            {"headers": {"Server": "Apache/2.4.49"}, "script_urls": [], "cookie_names": []}
        )
        assert claims == {"apache_httpd": "2.4.49"}

    def test_render_states_what_the_numbers_are(self):
        sites = [
            _site("a", {"server": "nginx/1.18.0"}, [], [{"product": "nginx", "version": "1.18.0"}])
        ]
        text = h.render(h.evaluate(sites, {"project": h.run_project}), ["note"])
        assert "not a benchmark of arbitrary sites" in text and "* note" in text

    def test_wilson_interval_contains_the_rate_and_is_wide_for_small_n(self):
        low, high = h.wilson(3, 3)
        assert high == pytest.approx(1.0) and low < 0.5


class TestLabelSheet:
    def test_round_trip_scores_precision_per_detector(self, tmp_path):
        sites = [_site("a", {"server": "nginx/1.18.0"}, [], [])]
        rows = h.label_rows(sites, {"project": h.run_project})
        assert rows and rows[0]["correct"] == ""
        path = tmp_path / "sheet.csv"
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=h.SHEET_FIELDS)
            writer.writeheader()
            rows[0]["correct"] = "y"
            writer.writerows(rows)
        scored = h.score_labels(path)
        assert scored["project"]["labelled"] == 1 and scored["project"]["precision"]["rate"] == 1.0

    def test_unmarked_rows_are_not_scored(self, tmp_path):
        path = tmp_path / "sheet.csv"
        path.write_text(
            "site,detector,product,version,evidence_hint,correct,note\na,project,nginx,1.1.1,u,,\n"
        )
        assert h.score_labels(path) == {}

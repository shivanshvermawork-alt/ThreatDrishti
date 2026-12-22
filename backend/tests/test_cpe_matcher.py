"""Matcher unit tests. SYNTHETIC rules only: every vendor/product here is invented ("acme").

Nothing in this file asserts anything about real CVEs; real-data checks live in tests/golden/.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.grounding.cpe_matcher import (
    CpeRule,
    Verdict,
    evaluate_rule,
    match_cve,
)


def R(
    version: str = "*",
    *,
    vendor: str = "acme",
    product: str = "widget",
    update: str = "*",
    vulnerable: bool = True,
    part: str = "a",
    **kwargs: Any,
) -> CpeRule:
    criteria = f"cpe:2.3:{part}:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"
    rule = CpeRule.from_criteria(criteria, vulnerable=vulnerable, **kwargs)
    assert rule is not None
    return rule


def verdict(rules: list[CpeRule], version: object, product: str = "widget") -> Verdict:
    return match_cve("CVE-2099-0001", rules, "acme", product, version)


class TestRanges:
    @pytest.mark.parametrize(
        ("bounds", "version", "expected"),
        [
            # start_including
            ({"start_including": "2.0"}, "1.9.9", False),
            ({"start_including": "2.0"}, "2.0", True),
            ({"start_including": "2.0"}, "2.0.1", True),
            # start_excluding
            ({"start_excluding": "2.0"}, "2.0", False),
            ({"start_excluding": "2.0"}, "2.0.1", True),
            ({"start_excluding": "2.0"}, "1.0", False),
            # end_including
            ({"end_including": "2.0"}, "1.9", True),
            ({"end_including": "2.0"}, "2.0", True),
            ({"end_including": "2.0"}, "2.0.1", False),
            # end_excluding
            ({"end_excluding": "2.0"}, "1.9.99", True),
            ({"end_excluding": "2.0"}, "2.0", False),
            ({"end_excluding": "2.0"}, "2.0.1", False),
            # both ends, every inclusive/exclusive combination
            ({"start_including": "1.0", "end_excluding": "2.0"}, "1.0", True),
            ({"start_including": "1.0", "end_excluding": "2.0"}, "2.0", False),
            ({"start_excluding": "1.0", "end_including": "2.0"}, "1.0", False),
            ({"start_excluding": "1.0", "end_including": "2.0"}, "2.0", True),
            ({"start_including": "1.0", "end_including": "1.0"}, "1.0", True),
            ({"start_excluding": "1.0", "end_excluding": "1.0"}, "1.0", False),
            # pre-release edges
            ({"end_excluding": "2.17.0"}, "2.17.0-rc1", True),
            ({"end_excluding": "2.17.0"}, "2.17.0", False),
            ({"start_including": "10.0.0"}, "10.0.0-M1", False),
            ({"end_including": "1.0.1f"}, "1.0.1c", True),
            ({"end_including": "1.0.1f"}, "1.0.1g", False),
        ],
    )
    def test_boundaries(self, bounds: dict[str, str], version: str, expected: bool) -> None:
        result = evaluate_rule(R(**bounds), version)
        assert (result.status == "match") is expected, (bounds, version, result)
        assert result.kind == "range"

    def test_wildcard_without_bounds_covers_every_version(self) -> None:
        result = evaluate_rule(R(), "9.9.9")
        assert result.status == "match" and result.kind == "any_version"

    def test_na_version_never_matches(self) -> None:
        result = evaluate_rule(R("-"), "1.0")
        assert result.status == "no_match" and result.kind == "not_applicable"

    def test_unorderable_bound_is_uncomparable_not_a_match(self) -> None:
        result = evaluate_rule(R(start_including="2.x"), "2.5")
        assert result.status == "uncomparable"

    def test_embedded_wildcard_in_criteria_is_uncomparable(self) -> None:
        rule = CpeRule.from_criteria("cpe:2.3:a:acme:widget:2.4.*:*:*:*:*:*:*:*")
        assert rule is not None
        assert evaluate_rule(rule, "2.4.9").status == "uncomparable"

    def test_checks_name_the_bounds_that_were_evaluated(self) -> None:
        result = evaluate_rule(R(start_including="1.0", end_excluding="2.0"), "1.5")
        assert [(c.bound, c.limit, c.satisfied) for c in result.checks] == [
            ("start_including", "1.0", True),
            ("end_excluding", "2.0", True),
        ]


class TestExact:
    def test_equal_version_matches(self) -> None:
        result = evaluate_rule(R("2.4.49"), "2.4.49")
        assert result.status == "match" and result.kind == "exact"

    def test_equal_in_ordering_matches(self) -> None:
        assert evaluate_rule(R("2.4"), "2.4.0").status == "match"

    @pytest.mark.parametrize("version", ["2.4.48", "2.4.50", "2.4.49-rc1", "2.4.490"])
    def test_different_version_does_not_match(self, version: str) -> None:
        assert evaluate_rule(R("2.4.49"), version).status == "no_match"

    def test_update_field_acts_as_a_qualifier(self) -> None:
        rule = R("1.0.2", update="beta1")
        assert evaluate_rule(rule, "1.0.2-beta1").status == "match"
        assert evaluate_rule(rule, "1.0.2").status == "no_match"  # the release is not the beta

    def test_exact_rule_ignores_nothing_it_should_not(self) -> None:
        # An exact-version rule with stray bounds is still judged by the version alone.
        rule = R("2.0", end_excluding="1.0")
        assert evaluate_rule(rule, "2.0").status == "match"


class TestNeedsVersion:
    @pytest.mark.parametrize("version", [None, "", "  ", "unknown", "n/a", "*", "-", 5, [], {}])
    def test_missing_version_never_matches(self, version: object) -> None:
        # Even a rule that covers every version must not match an unknown one.
        result = verdict([R()], version)
        assert result.status == "needs_version"
        assert not result.matched and result.fired == ()

    def test_unorderable_observed_version_is_uncomparable(self) -> None:
        result = verdict([R()], "banana")
        assert result.status == "uncomparable" and not result.matched


class TestIdentity:
    def test_other_product_never_matches(self) -> None:
        assert verdict([R()], "1.0", product="gadget").status == "no_match"

    def test_other_vendor_never_matches(self) -> None:
        assert match_cve("CVE-2099-1", [R()], "evil", "widget", "1.0").status == "no_match"

    def test_product_is_exact_not_prefix_or_substring(self) -> None:
        rules = [R(product="http_server")]
        for observed in ["http", "server", "http_server_pro", "http-server", "HTTP"]:
            assert match_cve("CVE-2099-1", rules, "acme", observed, "1.0").status == "no_match"

    def test_input_tokens_are_normalised(self) -> None:
        rules = [R(vendor="acme", product="http_server")]
        assert match_cve("CVE-2099-1", rules, " ACME ", "Http Server", "1.0").matched

    def test_a_non_vulnerable_entry_for_our_product_is_not_a_match(self) -> None:
        # "running on widget" (vulnerable=false) means widget is only the platform.
        assert verdict([R(vulnerable=False)], "1.0").status == "no_match"


class TestEvidence:
    def test_verdict_names_the_rule_and_the_bound_that_fired(self) -> None:
        rules = [
            R(start_including="2.0", end_excluding="3.0", rule_id=11),
            R("1.0", rule_id=12),
        ]
        result = verdict(rules, "2.5")
        assert result.matched
        (fired,) = result.fired
        assert fired.rule_id == 11
        assert fired.kind == "range"
        assert "end_excluding 3.0" in fired.describe()
        assert {(c.bound, c.limit) for c in fired.checks} == {
            ("start_including", "2.0"),
            ("end_excluding", "3.0"),
        }

    def test_multiple_rules_can_fire(self) -> None:
        result = verdict([R(end_excluding="3.0"), R("2.5")], "2.5")
        assert len(result.fired) == 2


class TestConfigurations:
    def test_configurations_are_or_ed(self) -> None:
        rules = [
            R("1.0", config_index=0),
            R("2.0", config_index=1),
        ]
        assert verdict(rules, "2.0").matched
        assert verdict(rules, "3.0").status == "no_match"

    def test_nodes_in_an_or_configuration(self) -> None:
        rules = [R("1.0", node_index=0), R("2.0", node_index=1)]
        assert verdict(rules, "2.0").matched

    def test_and_configuration_with_platform_is_a_conditional_match(self) -> None:
        rules = [
            R(end_excluding="3.0", node_index=0, config_operator="AND"),
            R("9", vendor="acme", product="os", part="o", vulnerable=False,
              node_index=1, config_operator="AND"),
        ]  # fmt: skip
        result = verdict(rules, "2.0")
        assert result.matched
        assert result.conditions == ("cpe:2.3:o:acme:os:9:*:*:*:*:*:*:*",)
        assert "unverified" in result.reason

    def test_and_configuration_fails_when_the_product_rule_fails(self) -> None:
        rules = [
            R(end_excluding="3.0", node_index=0, config_operator="AND"),
            R("9", product="os", part="o", vulnerable=False, node_index=1, config_operator="AND"),
        ]
        assert verdict(rules, "3.0").status == "no_match"

    def test_and_node_requires_all_rules(self) -> None:
        rules = [
            R(end_excluding="3.0", node_operator="AND"),
            R(start_including="2.5", node_operator="AND"),
        ]
        assert verdict(rules, "2.7").matched
        assert verdict(rules, "2.0").status == "no_match"

    def test_negated_node_flips_and_never_counts_as_evidence(self) -> None:
        rules = [R(end_excluding="3.0", node_negate=True)]
        assert verdict(rules, "2.0").status == "no_match"  # negated TRUE -> FALSE
        assert verdict(rules, "4.0").status == "no_match"  # negated FALSE -> TRUE but nothing fired

    def test_a_true_config_beats_a_conditional_one(self) -> None:
        rules = [
            R(end_excluding="3.0", config_index=0, node_index=0, config_operator="AND"),
            R("9", product="os", part="o", vulnerable=False,
              config_index=0, node_index=1, config_operator="AND"),
            R(end_excluding="3.0", config_index=1),
        ]  # fmt: skip
        result = verdict(rules, "2.0")
        assert result.matched and result.conditions == ()

    def test_other_product_vulnerable_rule_does_not_make_ours_vulnerable(self) -> None:
        rules = [R(product="gadget")]
        assert verdict(rules, "1.0").status == "no_match"

    def test_uncomparable_is_reported_when_nothing_else_matched(self) -> None:
        result = verdict([R(start_including="weird")], "1.0")
        assert result.status == "uncomparable"
        assert verdict([R(start_including="weird"), R("1.0", config_index=1)], "1.0").matched


class TestGarbage:
    @pytest.mark.parametrize(
        ("cve_id", "rules", "vendor", "product", "version"),
        [
            (None, [], None, None, None),
            (5, None, 1, 2, 3),
            ("CVE", [None, 5, "x", object()], "acme", "widget", "1.0"),
            ("CVE", [R()], {}, [], b"1.0"),
            ("CVE", [R()], "acme", "widget", "9" * 10_000),
            ("CVE", [R()], "a" * 10_000, "b" * 10_000, "1.0"),
            ("CVE", [], "acme", "widget", "1.0"),
        ],
    )
    def test_never_raises_and_never_matches(
        self, cve_id: Any, rules: Any, vendor: Any, product: Any, version: Any
    ) -> None:
        result = match_cve(cve_id, rules or [], vendor, product, version)
        assert isinstance(result, Verdict)
        assert result.status != "match" or result.fired  # a match always carries evidence

    @pytest.mark.parametrize("version", [None, "", "x" * 5000, "\x00", "1.0\n2.0", "💥", 1e9])
    def test_evaluate_rule_never_raises(self, version: Any) -> None:
        assert evaluate_rule(R(end_excluding="2.0"), version).status in {
            "match",
            "no_match",
            "uncomparable",
        }

    def test_from_row_tolerates_bad_rows(self) -> None:
        assert CpeRule.from_row(None) is None
        assert CpeRule.from_row(object()) is None

        class Row:
            criteria = "not a cpe"
            version_start_including = version_start_excluding = None
            version_end_including = version_end_excluding = None
            vulnerable = True
            id = 1
            config_index = node_index = 0
            config_operator = None
            node_operator = "OR"
            node_negate = False

        assert CpeRule.from_row(Row()) is None

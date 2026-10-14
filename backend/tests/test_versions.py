"""Version ordering rules (documented in app/grounding/versions.py). Pure, offline."""

from __future__ import annotations

import pytest

from app.grounding.versions import compare_versions, is_unknown_version, parse_version

ASCENDING_CHAINS = [
    ["2.4.9", "2.4.49", "2.4.50", "2.4.51"],
    ["7.4.3", "7.4.30", "7.5.0", "8.0.0"],
    ["1.0.1", "1.0.1a", "1.0.1f", "1.0.1z", "1.0.2"],  # OpenSSL letters
    ["2.17.0-rc1", "2.17.0-rc2", "2.17.0", "2.17.1"],
    ["10.0.0-M1", "10.0.0-M2", "10.0.0-M10", "10.0.0-RC1", "10.0.0", "10.0.1"],  # Tomcat style
    ["1.0-dev", "1.0-alpha1", "1.0-alpha2", "1.0-beta1", "1.0-rc1", "1.0", "1.0-sp1"],
    ["3.4.1", "3.5.0", "3.7.1", "4.0.0-beta.1", "4.0.0-beta.2", "4.0.0"],
    ["2.0.0", "2.0.0-1", "2.0.0-2", "2.0.1"],
    ["9.0.0.M1", "9.0.0.M26", "9.0.0"],
    ["0.9.8y", "0.9.8z", "0.9.8za", "0.9.8zh", "0.9.8zz", "0.9.9"],
]


@pytest.mark.parametrize("chain", ASCENDING_CHAINS)
def test_chains_are_strictly_ascending_pairwise(chain: list[str]) -> None:
    for i, low in enumerate(chain):
        for high in chain[i + 1 :]:
            assert compare_versions(low, high) == -1, (low, high)
            assert compare_versions(high, low) == 1, (high, low)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("2.4", "2.4.0"),
        ("2.4.0.0", "2.4"),
        ("v2.4.49", "2.4.49"),
        ("2.0.0-final", "2.0.0"),
        ("2.0.0-GA", "2.0.0"),
        ("1.0+build5", "1.0"),
        ("2.17.0-RC1", "2.17.0-rc1"),
        ("2.17.0.rc.1", "2.17.0-rc1"),
        ("  2.4.49 ", "2.4.49"),
        ("10.0.0_M1", "10.0.0-M1"),
        ("1.0.1F", "1.0.1f"),
    ],
)
def test_equal_versions(a: str, b: str) -> None:
    assert compare_versions(a, b) == 0
    assert compare_versions(b, a) == 0


def test_release_is_numeric_not_lexicographic() -> None:
    assert compare_versions("2.4.9", "2.4.10") == -1
    assert compare_versions("10.0", "9.9.9") == 1


def test_prerelease_flag() -> None:
    assert parse_version("2.17.0-rc1").is_prerelease  # type: ignore[union-attr]
    assert parse_version("10.0.0-M1").is_prerelease  # type: ignore[union-attr]
    assert not parse_version("2.17.0").is_prerelease  # type: ignore[union-attr]
    assert not parse_version("1.0.1f").is_prerelease  # type: ignore[union-attr]


def test_glued_letter_versus_beta_number() -> None:
    assert compare_versions("1.0b", "1.0") == 1  # patch letter b
    assert compare_versions("1.0b1", "1.0") == -1  # beta 1


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "x",
        "latest",
        "2.4.x",
        "2.4.*",
        "1..2",
        ".1",
        "1.",
        "2.4.49-foo",
        "2.4.49 beta!",
        "a.b.c",
        "-",
        "*",
        "1.0.1fz",
        "1.0-rc1-wat",
        "٢.٤.٤٩",  # Arabic-Indic digits must not be read as 2.4.49
        "1" + ".1" * 20,
        "9" * 40,
        "1." + "9" * 40,
        "x" * 500,
    ],
)
def test_unparseable_versions(text: str) -> None:
    assert parse_version(text) is None
    assert compare_versions(text, "1.0") is None
    assert compare_versions("1.0", text) is None


@pytest.mark.parametrize("value", [None, 5, 2.4, b"2.4", [], {}, object(), True])
def test_non_strings_never_raise(value: object) -> None:
    assert parse_version(value) is None
    assert compare_versions(value, "1.0") is None


@pytest.mark.parametrize(
    ("value", "unknown"),
    [
        (None, True),
        ("", True),
        ("  ", True),
        ("unknown", True),
        ("UNKNOWN", True),
        ("n/a", True),
        ("*", True),
        ("-", True),
        ("?", True),
        (3, True),
        ("2.4.49", False),
        ("latest", False),  # a weird version, not a missing one
    ],
)
def test_is_unknown_version(value: object, unknown: bool) -> None:
    assert is_unknown_version(value) is unknown

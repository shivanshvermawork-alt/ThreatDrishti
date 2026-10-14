"""CPE 2.3 string parsing (the first part of app.grounding.cpe_matcher)."""

from __future__ import annotations

import pytest

from app.grounding.cpe_matcher import (
    Cpe23,
    escape_cpe_component,
    normalize_token,
    parse_cpe23,
)


class TestParse:
    def test_plain_string(self) -> None:
        cpe = parse_cpe23("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        assert cpe == Cpe23(
            part="a",
            vendor="apache",
            product="http_server",
            version="2.4.49",
            update="*",
            edition="*",
            language="*",
            sw_edition="*",
            target_sw="*",
            target_hw="*",
            other="*",
        )
        assert cpe.version_is_concrete

    def test_wildcard_and_na_versions_are_not_concrete(self) -> None:
        any_version = parse_cpe23("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*")
        na_version = parse_cpe23("cpe:2.3:a:apache:log4j:-:*:*:*:*:*:*:*")
        assert any_version is not None and not any_version.version_is_concrete
        assert na_version is not None and not na_version.version_is_concrete
        assert na_version.version == "-"

    def test_escaped_characters_are_unescaped(self) -> None:
        cpe = parse_cpe23(r"cpe:2.3:a:acme:c\+\+_lib:1.0\:rc1:*:*:*:*:*:*:*")
        assert cpe is not None
        assert cpe.product == "c++_lib"
        assert cpe.version == "1.0:rc1"  # an escaped colon does not split the field

    def test_literal_star_is_not_the_wildcard(self) -> None:
        cpe = parse_cpe23(r"cpe:2.3:a:acme:widget:\*:*:*:*:*:*:*:*")
        assert cpe is not None
        assert cpe.version == r"\*"
        assert cpe.version not in ("*", "-")  # a literal asterisk, not ANY

    def test_embedded_wildcard_is_flagged(self) -> None:
        cpe = parse_cpe23("cpe:2.3:a:acme:widget:2.4.*:*:*:*:*:*:*:*")
        assert cpe is not None
        assert cpe.has_embedded_wildcard
        assert not cpe.version_is_concrete

    def test_part_is_lowercased_and_prefix_case_insensitive(self) -> None:
        cpe = parse_cpe23("CPE:2.3:O:linux:linux_kernel:5.4:*:*:*:*:*:*:*")
        assert cpe is not None and cpe.part == "o"

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "cpe:2.3:a:apache:http_server",  # too short
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*:*",  # too long
            "cpe:/a:apache:http_server:2.4.49",  # CPE 2.2 URI, not supported
            "cpe:2.2:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            "cpe:2.3:z:apache:http_server:2.4.49:*:*:*:*:*:*:*",  # bad part
            "cpe:2.3:a::http_server:2.4.49:*:*:*:*:*:*:*",  # empty vendor
            "cpe:2.3:a:apache::2.4.49:*:*:*:*:*:*:*",  # empty product
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:\\",  # dangling escape
            "x" * 5000,
        ],
    )
    def test_malformed_returns_none(self, text: str) -> None:
        assert parse_cpe23(text) is None

    @pytest.mark.parametrize("value", [None, 5, 1.5, b"cpe:2.3", [], {}, object()])
    def test_non_strings_return_none_not_raise(self, value: object) -> None:
        assert parse_cpe23(value) is None


class TestTokens:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("Apache", "apache"),
            ("  HTTP Server ", "http_server"),
            ("Http  Server", "http_server"),
            ("", ""),
            (None, ""),
            (42, ""),
        ],
    )
    def test_normalize_token(self, raw: object, expected: str) -> None:
        assert normalize_token(raw) == expected

    def test_escape_round_trips_through_the_parser(self) -> None:
        for product in ["http_server", "c++", "a:b", "x*y", "plain"]:
            text = f"cpe:2.3:a:v:{escape_cpe_component(product)}:1:*:*:*:*:*:*:*"
            parsed = parse_cpe23(text)
            assert parsed is not None
            assert parsed.product == product

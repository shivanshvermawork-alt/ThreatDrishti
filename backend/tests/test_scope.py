"""Scope validator: domains, subdomains, CIDRs, lookalikes and parser-confusion edge cases."""

from __future__ import annotations

import pytest

from app.scope import (
    InvalidScopeRuleError,
    InvalidTargetError,
    OutOfScopeError,
    ScopeConfig,
    ScopeValidator,
    extract_host,
    normalize_cidr_rule,
    normalize_domain_rule,
)


def validator(domains: list[str] | None = None, cidrs: list[str] | None = None) -> ScopeValidator:
    return ScopeValidator.from_lists(domains or [], cidrs or [])


class TestDomainMatching:
    v = validator(["example.com"])

    @pytest.mark.parametrize(
        "target",
        [
            "example.com",
            "EXAMPLE.COM",
            "example.com.",
            "www.example.com",
            "a.b.c.example.com",
            "https://example.com",
            "https://www.example.com/path?q=1#frag",
            "http://example.com:8080/",
            "example.com:443",
            "wss://api.example.com/socket",
        ],
    )
    def test_in_scope(self, target: str) -> None:
        decision = self.v.check(target)
        assert decision.allowed, decision.reason
        assert decision.matched_rule == "example.com"

    @pytest.mark.parametrize(
        "target",
        [
            "evil-example.com",  # lookalike: shares a suffix string, not a label boundary
            "notexample.com",
            "example.com.evil.io",  # in scope name used as a subdomain of an attacker domain
            "example.comevil.io",
            "example.org",
            "com",
            "xn--exmple-cua.com",  # punycode lookalike
            "exаmple.com",  # Cyrillic 'a' (U+0430) lookalike, written as an escape
            "https://evil.com/example.com",  # in-scope name only in the path
            "https://evil.com?host=example.com",
            "https://evil.com#example.com",
        ],
    )
    def test_out_of_scope(self, target: str) -> None:
        assert not self.v.is_in_scope(target), target

    @pytest.mark.parametrize(
        "target",
        [
            "https://example.com@evil.com/",  # userinfo trick: browser goes to evil.com
            "https://evil.com@example.com/",  # reversed trick is also refused (credentials)
            "https://example.com\\@evil.com/",  # backslash parser differential
            "https://example.com\\.evil.com/",
            "https://exa%6dple.com/",  # percent-encoded host
            "example.com\n",
            "exam ple.com",
            "javascript://example.com/%0aalert(1)",
            "file://example.com/etc/passwd",
            "ftp://example.com/",
            "chrome-extension://example.com/",
            "https://example.com:99999/",
            "https://example.com:abc/",
            "https://[::1/",
            "",
            "   ",
            "https://",
            "://example.com",
        ],
    )
    def test_malformed_or_tricky_targets_are_rejected(self, target: str) -> None:
        decision = self.v.check(target)
        assert not decision.allowed, target

    def test_unicode_hosts_are_converted_to_punycode_before_matching(self) -> None:
        v = validator(["bücher.example"])
        assert v.is_in_scope("https://bücher.example/")
        assert v.is_in_scope("xn--bcher-kva.example")
        assert not v.is_in_scope("bucher.example")

    def test_wildcard_rule_matches_subdomains_only(self) -> None:
        v = validator(["*.staging.example.org"])
        assert v.is_in_scope("app.staging.example.org")
        assert v.is_in_scope("a.b.staging.example.org")
        assert not v.is_in_scope("staging.example.org")
        assert not v.is_in_scope("evilstaging.example.org")

    def test_multiple_rules(self) -> None:
        v = validator(["example.com", "example.net"])
        assert v.is_in_scope("x.example.net")
        assert not v.is_in_scope("example.org")

    def test_localhost_rule(self) -> None:
        v = validator(["localhost"])
        assert v.is_in_scope("http://localhost:3000/")
        assert v.is_in_scope("app.localhost")
        assert not v.is_in_scope("notlocalhost")

    def test_domain_rule_never_matches_an_ip(self) -> None:
        assert not validator(["example.com"]).is_in_scope("93.184.216.34")
        assert not validator(["127.0.0.1.example.com"]).is_in_scope("127.0.0.1")


class TestCidrMatching:
    v = validator(cidrs=["10.20.0.0/24", "2001:db8::/48", "192.168.1.5/32"])

    @pytest.mark.parametrize(
        "target",
        [
            "10.20.0.1",
            "10.20.0.255",
            "http://10.20.0.7:8080/admin",
            "[2001:db8::1]",
            "https://[2001:db8:0:ffff::5]:8443/",
            "2001:db8::beef",
            "192.168.1.5",
            "::ffff:10.20.0.9",  # IPv4-mapped IPv6 is unwrapped
        ],
    )
    def test_in_scope(self, target: str) -> None:
        assert self.v.is_in_scope(target), self.v.check(target).reason

    @pytest.mark.parametrize(
        "target",
        [
            "10.20.1.1",
            "10.19.255.255",
            "10.21.0.0",
            "192.168.1.6",
            "[2001:db9::1]",
            "8.8.8.8",
            "::ffff:8.8.8.8",
            "0x0a.0x14.0.1",  # alternate IPv4 spellings are not parsed as IPs -> not in scope
            "167772161",
            "fe80::1%eth0",  # zone ids are refused
        ],
    )
    def test_out_of_scope(self, target: str) -> None:
        assert not self.v.is_in_scope(target), target

    def test_ip_family_mismatch_is_not_a_match(self) -> None:
        assert not validator(cidrs=["10.0.0.0/8"]).is_in_scope("::a00:1")


class TestEmptyScopeFailsClosed:
    def test_nothing_is_allowed(self) -> None:
        v = validator()
        for target in ("example.com", "10.0.0.1", "localhost", "::1"):
            assert not v.is_in_scope(target)


class TestRequire:
    def test_returns_decision_when_allowed(self) -> None:
        assert validator(["example.com"]).require("https://example.com").allowed

    def test_raises_out_of_scope_error(self) -> None:
        with pytest.raises(OutOfScopeError) as info:
            validator(["example.com"]).require("https://evil-example.com")
        assert info.value.decision.host == "evil-example.com"
        assert not info.value.decision.allowed


class TestRuleValidation:
    @pytest.mark.parametrize(
        ("raw", "canonical"),
        [
            ("Example.COM", "example.com"),
            ("  example.com. ", "example.com"),
            ("*.Example.com", "*.example.com"),
            ("localhost", "localhost"),
        ],
    )
    def test_domain_rules_are_canonicalized(self, raw: str, canonical: str) -> None:
        assert normalize_domain_rule(raw) == canonical

    @pytest.mark.parametrize(
        "raw",
        [
            "com", "*", "*.", "*.com.", "", "a..b.com", "-bad.com", "bad-.com", "has space.com",
            "http://example.com", "example.com/path", "10.0.0.1", "*.*.example.com",
            "a" * 64 + ".com",
        ],
    )  # fmt: skip
    def test_bad_domain_rules(self, raw: str) -> None:
        with pytest.raises(InvalidScopeRuleError):
            normalize_domain_rule(raw)

    def test_wildcard_single_label_is_rejected(self) -> None:
        with pytest.raises(InvalidScopeRuleError):
            normalize_domain_rule("*.com")

    @pytest.mark.parametrize(
        ("raw", "canonical"),
        [
            ("10.0.0.0/24", "10.0.0.0/24"),
            ("10.0.0.5", "10.0.0.5/32"),
            ("2001:DB8::/48", "2001:db8::/48"),
        ],
    )
    def test_cidr_rules_are_canonicalized(self, raw: str, canonical: str) -> None:
        assert normalize_cidr_rule(raw) == canonical

    @pytest.mark.parametrize(
        "raw",
        [
            "0.0.0.0/0", "10.0.0.0/7", "::/0", "2001:db8::/31", "10.0.0.5/24",
            "not-a-cidr", "", "10.0.0.0/33",
        ],
    )  # fmt: skip
    def test_bad_cidr_rules(self, raw: str) -> None:
        with pytest.raises(InvalidScopeRuleError):
            normalize_cidr_rule(raw)

    def test_scope_config_validates_and_deduplicates(self) -> None:
        config = ScopeConfig(
            allowed_domains=["Example.com", "example.com"], allowed_cidrs=["10.0.0.0/24"]
        )
        assert config.allowed_domains == ["example.com"]

    def test_scope_config_rejects_bad_rules(self) -> None:
        with pytest.raises(ValueError):  # noqa: PT011 - pydantic ValidationError is a ValueError
            ScopeConfig(allowed_domains=["com"])
        with pytest.raises(ValueError):  # noqa: PT011
            ScopeConfig(allowed_cidrs=["0.0.0.0/0"])

    def test_scope_config_rejects_unknown_fields(self) -> None:
        with pytest.raises(ValueError):  # noqa: PT011
            ScopeConfig(allowed_domains=[], allow_everything=True)  # type: ignore[call-arg]


class TestExtractHost:
    @pytest.mark.parametrize(
        ("target", "host"),
        [
            ("https://User.Example.COM:8443/a?b#c", "user.example.com"),
            ("example.com:80", "example.com"),
            ("[::1]:8000", "::1"),
            ("::1", "::1"),
            ("http://127.0.0.1:8000/health", "127.0.0.1"),
            ("http://[::ffff:127.0.0.1]/", "127.0.0.1"),
        ],
    )
    def test_extracts_normalized_host(self, target: str, host: str) -> None:
        assert extract_host(target) == host

    def test_invalid_raises(self) -> None:
        with pytest.raises(InvalidTargetError):
            extract_host("https://user:pass@example.com/")

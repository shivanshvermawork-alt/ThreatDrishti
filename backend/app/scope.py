"""Server-side scope validation.

Every target that reaches a tool, and every telemetry URL, is checked here. The validator is
purely lexical: it NEVER resolves DNS or opens a connection. An empty scope allows nothing.

Semantics (see docs/SPEC.md section 9.1):
  * ``example.com``    matches ``example.com`` and all of its subdomains.
  * ``*.example.com``  matches subdomains only.
  * Matching is by whole DNS label, so ``evil-example.com`` never matches ``example.com``.
  * IP literals are matched against CIDRs only; domain rules never match an IP.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

ALLOWED_SCHEMES = frozenset({"http", "https", "ws", "wss"})
MIN_PREFIX_V4 = 8
MIN_PREFIX_V6 = 32

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_CONTROL_OR_SPACE = re.compile(r"[\x00-\x20\x7f\\]")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class InvalidTargetError(ValueError):
    """The target string cannot be interpreted as a host/URL at all."""


class InvalidScopeRuleError(ValueError):
    """A scope rule (domain or CIDR) is malformed or dangerously broad."""


class OutOfScopeError(PermissionError):
    """Raised by ``ScopeValidator.require`` when a target is not in scope."""

    def __init__(self, decision: ScopeDecision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


# --------------------------------------------------------------------------- rule normalization


def _to_ascii_host(host: str) -> str:
    """Lowercase, drop one trailing dot, convert IDN to punycode, and validate every label."""
    host = host.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise ValueError("empty host")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid host name: {exc}") from exc
    if len(host) > 253:
        raise ValueError("host name longer than 253 characters")
    labels = host.split(".")
    if not all(_LABEL.match(label) for label in labels):
        raise ValueError("host contains an invalid DNS label")
    return host


def normalize_domain_rule(rule: str) -> str:
    """Return the canonical form of a domain rule or raise ``InvalidScopeRuleError``."""
    raw = rule.strip().lower()
    wildcard = raw.startswith("*.")
    base = raw[2:] if wildcard else raw
    try:
        host = _to_ascii_host(base)
    except ValueError as exc:
        raise InvalidScopeRuleError(f"bad domain rule {rule!r}: {exc}") from exc
    if _parse_ip(host) is not None:
        raise InvalidScopeRuleError(
            f"bad domain rule {rule!r}: IP addresses belong in allowed_cidrs"
        )
    # A single label such as "com" would put a whole TLD in scope. "localhost" is the exception.
    if "." not in host and host != "localhost":
        raise InvalidScopeRuleError(
            f"bad domain rule {rule!r}: single-label rules are not allowed (except 'localhost')"
        )
    return f"*.{host}" if wildcard else host


def normalize_cidr_rule(rule: str) -> str:
    """Return the canonical CIDR string or raise ``InvalidScopeRuleError``."""
    try:
        network = ipaddress.ip_network(rule.strip(), strict=True)
    except ValueError as exc:
        raise InvalidScopeRuleError(f"bad CIDR rule {rule!r}: {exc}") from exc
    minimum = MIN_PREFIX_V4 if network.version == 4 else MIN_PREFIX_V6
    if network.prefixlen < minimum:
        raise InvalidScopeRuleError(
            f"bad CIDR rule {rule!r}: prefix /{network.prefixlen} is broader than the "
            f"allowed minimum /{minimum}"
        )
    return str(network)


class ScopeConfig(BaseModel):
    """The scope stored on a Project. Rules are validated and canonicalized on construction."""

    model_config = ConfigDict(extra="forbid")

    allowed_domains: list[str] = Field(default_factory=list, max_length=500)
    allowed_cidrs: list[str] = Field(default_factory=list, max_length=500)

    @field_validator("allowed_domains")
    @classmethod
    def _domains(cls, value: list[str]) -> list[str]:
        return list(dict.fromkeys(normalize_domain_rule(item) for item in value))

    @field_validator("allowed_cidrs")
    @classmethod
    def _cidrs(cls, value: list[str]) -> list[str]:
        return list(dict.fromkeys(normalize_cidr_rule(item) for item in value))


# --------------------------------------------------------------------------- target parsing


def _parse_ip(host: str) -> IPAddress | None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:
            return None
        if address.ipv4_mapped is not None:
            return address.ipv4_mapped
    return address


def extract_host(target: str) -> str:
    """Extract and normalize the host from a URL, ``host[:port]`` or bare IP.

    Returns a lowercase ASCII hostname or the canonical text of an IP literal.
    Raises ``InvalidTargetError`` for anything ambiguous; ambiguity is treated as out of scope.
    """
    raw = target  # deliberately not stripped: stray whitespace/newlines are refused below
    if not raw:
        raise InvalidTargetError("empty target")
    if _CONTROL_OR_SPACE.search(raw):
        raise InvalidTargetError("target contains whitespace, control characters or backslashes")

    # Bare IPv6 literals ("::1") cannot go through URL parsing without brackets.
    bare_ip = _parse_ip(raw)
    if bare_ip is not None:
        return str(bare_ip)
    if "%" in raw.split("/", 1)[0] and "://" not in raw:
        raise InvalidTargetError("percent-encoding is not allowed in a host")

    try:
        parts = urlsplit(raw if "://" in raw else f"//{raw}")
        scheme = parts.scheme.lower()
        _ = parts.port  # raises ValueError for non-numeric / out-of-range ports
        host = parts.hostname
        has_userinfo = (
            parts.username is not None or parts.password is not None or "@" in parts.netloc
        )
    except ValueError as exc:
        raise InvalidTargetError(f"unparseable target: {exc}") from exc

    if scheme and scheme not in ALLOWED_SCHEMES:
        raise InvalidTargetError(f"scheme {scheme!r} is not allowed")
    if has_userinfo:
        raise InvalidTargetError("credentials in a target are not allowed")
    if not host:
        raise InvalidTargetError("no host in target")

    ip = _parse_ip(host)
    if ip is not None:
        return str(ip)
    try:
        return _to_ascii_host(host)
    except ValueError as exc:
        raise InvalidTargetError(str(exc)) from exc


# --------------------------------------------------------------------------- validator


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    allowed: bool
    reason: str
    host: str | None = None
    matched_rule: str | None = None
    kind: Literal["domain", "cidr", "invalid", "none"] = "none"


class ScopeValidator:
    """Checks targets against one project's scope. Immutable after construction."""

    def __init__(self, config: ScopeConfig) -> None:
        self._domain_rules: tuple[str, ...] = tuple(config.allowed_domains)
        self._networks: tuple[IPNetwork, ...] = tuple(
            ipaddress.ip_network(rule) for rule in config.allowed_cidrs
        )

    @classmethod
    def from_lists(cls, allowed_domains: list[str], allowed_cidrs: list[str]) -> ScopeValidator:
        return cls(ScopeConfig(allowed_domains=allowed_domains, allowed_cidrs=allowed_cidrs))

    def check(self, target: str) -> ScopeDecision:
        try:
            host = extract_host(target)
        except InvalidTargetError as exc:
            return ScopeDecision(False, f"invalid target: {exc}", kind="invalid")

        ip = _parse_ip(host)
        if ip is not None:
            for network in self._networks:
                if ip.version == network.version and ip in network:
                    return ScopeDecision(
                        True, "ip is inside an allowed CIDR", host, str(network), "cidr"
                    )
            return ScopeDecision(False, "ip is not inside any allowed CIDR", host)

        for rule in self._domain_rules:
            if self._domain_matches(host, rule):
                return ScopeDecision(True, "host matches an allowed domain", host, rule, "domain")
        return ScopeDecision(False, "host does not match any allowed domain", host)

    def is_in_scope(self, target: str) -> bool:
        return self.check(target).allowed

    def require(self, target: str) -> ScopeDecision:
        decision = self.check(target)
        if not decision.allowed:
            raise OutOfScopeError(decision)
        return decision

    @staticmethod
    def _domain_matches(host: str, rule: str) -> bool:
        if rule.startswith("*."):
            return host.endswith(rule[1:])  # rule[1:] == ".example.com"
        return host == rule or host.endswith(f".{rule}")

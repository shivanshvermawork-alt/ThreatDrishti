"""Deterministic CPE handling and version-range matching (docs/SPEC.md section 5).

Pure functions: no network, no database, no LLM. Nothing in here may raise on bad input - garbage
in means "no match" / ``None`` out, never an exception.

Contents:
  * CPE 2.3 formatted-string parsing, including backslash escapes
  * ``CpeRule`` / ``evaluate_rule``: one cpeMatch entry against an observed version
    (version ordering lives in ``versions.py`` and is documented there)
  * ``match_cve``: configuration trees (OR / AND / "running on" / negate) -> a ``Verdict`` that
    names the rule and the bounds that fired

A CVE is a positive result only when ``Verdict.status == "match"``. ``needs_version`` (version
unknown) and ``uncomparable`` (version or bound cannot be ordered) are never positives.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from app.grounding.versions import (
    ParsedVersion,
    compare_versions,
    is_unknown_version,
    parse_version,
)

__all__ = [
    "ANY",
    "NA",
    "BoundCheck",
    "Cpe23",
    "CpeRule",
    "FiredRule",
    "ParsedVersion",
    "RuleResult",
    "Verdict",
    "compare_versions",
    "escape_cpe_component",
    "evaluate_rule",
    "is_unknown_version",
    "match_cve",
    "normalize_token",
    "parse_cpe23",
    "parse_version",
]

ANY = "*"
NA = "-"

_MAX_CPE_LENGTH = 1024
_CPE_PARTS = frozenset({"a", "o", "h", "*"})
_FIELD_NAMES = (
    "part",
    "vendor",
    "product",
    "version",
    "update",
    "edition",
    "language",
    "sw_edition",
    "target_sw",
    "target_hw",
    "other",
)


@dataclass(frozen=True, slots=True)
class Cpe23:
    """A parsed CPE 2.3 formatted string.

    Component values are unescaped (``c\\+\\+`` becomes ``c++``). ``*`` means ANY and ``-`` means
    NOT-APPLICABLE, exactly as in the CPE spec. The one oddity: a component that is *only* an
    escaped ``*`` or ``-`` keeps its backslash, so a literal never collides with the wildcard.
    """

    part: str
    vendor: str
    product: str
    version: str
    update: str
    edition: str
    language: str
    sw_edition: str
    target_sw: str
    target_hw: str
    other: str
    has_embedded_wildcard: bool = False
    """True if any component mixes an unescaped ``*``/``?`` with other characters (``2.4.*``)."""

    @property
    def version_is_concrete(self) -> bool:
        """True when the version component names one specific version (not ``*``/``-``)."""
        return self.version not in (ANY, NA) and not self.has_embedded_wildcard


def _split_unescaped(text: str) -> list[str] | None:
    """Split on ``:`` that is not preceded by a backslash. Keeps the escapes in the pieces."""
    pieces: list[str] = []
    current: list[str] = []
    i = 0
    while i < len(text):
        char = text[i]
        if char == "\\":
            if i + 1 >= len(text):
                return None  # dangling escape
            current.append(text[i : i + 2])
            i += 2
            continue
        if char == ":":
            pieces.append("".join(current))
            current = []
        else:
            current.append(char)
        i += 1
    pieces.append("".join(current))
    return pieces


def _unescape(raw: str) -> tuple[str, bool]:
    """Return (value, mixes_wildcard). Wildcards are only unescaped ``*`` / ``?``."""
    if raw in (ANY, NA):
        return raw, False
    out: list[str] = []
    wildcard = False
    i = 0
    while i < len(raw):
        char = raw[i]
        if char == "\\" and i + 1 < len(raw):
            out.append(raw[i + 1])
            i += 2
            continue
        if char in "*?":
            wildcard = True
        out.append(char)
        i += 1
    value = "".join(out)
    if raw in ("\\*", "\\-"):
        return raw, False  # literal "*" / "-": keep the backslash so it is not a wildcard
    return value, wildcard


def parse_cpe23(text: object) -> Cpe23 | None:
    """Parse ``cpe:2.3:a:vendor:product:version:...`` (13 fields). ``None`` if malformed."""
    if not isinstance(text, str) or not text or len(text) > _MAX_CPE_LENGTH:
        return None
    pieces = _split_unescaped(text.strip())
    if pieces is None or len(pieces) != 13:
        return None
    if pieces[0].lower() != "cpe" or pieces[1] != "2.3":
        return None
    values: list[str] = []
    wildcard = False
    for raw in pieces[2:]:
        if raw == "":
            return None  # CPE 2.3 requires every field to be present
        value, mixed = _unescape(raw)
        values.append(value)
        wildcard = wildcard or mixed
    if values[0].lower() not in _CPE_PARTS or not values[1] or not values[2]:
        return None
    values[0] = values[0].lower()
    return Cpe23(**dict(zip(_FIELD_NAMES, values, strict=True)), has_embedded_wildcard=wildcard)


def normalize_token(value: object) -> str:
    """Lowercase CPE-style token: trimmed, internal whitespace becomes ``_``. Never raises."""
    if not isinstance(value, str):
        return ""
    return "_".join(value.strip().lower().split())


_CPE_SPECIALS = frozenset("\\:*?!\"#$%&'()+,/;<=>@[]^`{|}~")


def escape_cpe_component(value: str) -> str:
    """Escape a plain token for use inside a CPE 2.3 string (``c++`` becomes ``c\\+\\+``)."""
    return "".join("\\" + ch if ch in _CPE_SPECIALS else ch for ch in value)


# ======================================================================================
# Rules, evaluation, configuration trees and verdicts
# ======================================================================================

Tri = Literal["true", "false", "unknown"]
VerdictStatus = Literal["match", "no_match", "needs_version", "uncomparable"]

BOUND_NAMES = ("start_including", "start_excluding", "end_including", "end_excluding")

logger = logging.getLogger("threatdrishti.matcher")


@dataclass(frozen=True, slots=True)
class BoundCheck:
    """One comparison that was made: ``bound`` is a BOUND_NAMES entry or ``"version"``."""

    bound: str
    limit: str
    satisfied: bool | None  # None = could not be compared


@dataclass(frozen=True, slots=True)
class CpeRule:
    """One ``cpeMatch`` entry plus its position in the configuration tree."""

    criteria: str
    vendor: str
    product: str
    version: str = ANY
    update: str = ANY
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None
    vulnerable: bool = True
    rule_id: int | None = None
    config_index: int = 0
    node_index: int = 0
    config_operator: str | None = None
    node_operator: str = "OR"
    node_negate: bool = False
    has_embedded_wildcard: bool = False

    @classmethod
    def from_criteria(cls, criteria: str, **fields: Any) -> CpeRule | None:
        """Build a rule from a CPE 2.3 string; ``None`` if the string is malformed."""
        cpe = parse_cpe23(criteria)
        if cpe is None:
            return None
        return cls(
            criteria=criteria,
            vendor=cpe.vendor.lower(),
            product=cpe.product.lower(),
            version=cpe.version,
            update=cpe.update,
            has_embedded_wildcard=cpe.has_embedded_wildcard,
            **fields,
        )

    @classmethod
    def from_row(cls, row: Any) -> CpeRule | None:
        """Build a rule from a ``CpeMatch`` database row (duck-typed, so this stays DB-free)."""
        try:
            return cls.from_criteria(
                row.criteria,
                start_including=row.version_start_including,
                start_excluding=row.version_start_excluding,
                end_including=row.version_end_including,
                end_excluding=row.version_end_excluding,
                vulnerable=bool(row.vulnerable),
                rule_id=row.id,
                config_index=int(row.config_index or 0),
                node_index=int(row.node_index or 0),
                config_operator=row.config_operator,
                node_operator=row.node_operator or "OR",
                node_negate=bool(row.node_negate),
            )
        except (AttributeError, TypeError, ValueError):
            return None

    @property
    def bounds(self) -> tuple[tuple[str, str], ...]:
        return tuple(
            (name, value) for name in BOUND_NAMES if (value := getattr(self, name)) is not None
        )


@dataclass(frozen=True, slots=True)
class RuleResult:
    status: Literal["match", "no_match", "uncomparable"]
    kind: Literal["exact", "range", "any_version", "not_applicable", "none"]
    checks: tuple[BoundCheck, ...] = ()
    note: str = ""


@dataclass(frozen=True, slots=True)
class FiredRule:
    """Evidence: the rule that matched, where it sits, and every comparison that was made."""

    criteria: str
    rule_id: int | None
    config_index: int
    node_index: int
    kind: str
    checks: tuple[BoundCheck, ...]

    def describe(self) -> str:
        parts = [f"{c.bound} {c.limit}" for c in self.checks if c.satisfied]
        return f"{self.kind} match on {self.criteria}" + (f" ({'; '.join(parts)})" if parts else "")


@dataclass(frozen=True, slots=True)
class Verdict:
    """The only thing that may turn into a finding. ``status == "match"`` is the sole positive."""

    status: VerdictStatus
    cve_id: str = ""
    fired: tuple[FiredRule, ...] = ()
    conditions: tuple[str, ...] = ()
    """CPEs of "running on" / platform nodes that this CVE additionally requires and that were NOT
    verified (we only observe the product itself). Non-empty means a conditional match."""
    reason: str = ""

    @property
    def matched(self) -> bool:
        return self.status == "match"


@dataclass(frozen=True, slots=True)
class Observation:
    vendor: str
    product: str
    version: str


def evaluate_rule(rule: CpeRule, observed_version: object) -> RuleResult:
    """Does ``observed_version`` fall inside this one rule? Vendor/product are checked by callers.

    * concrete version in the criteria  -> the observed version must equal it (string equality, or
      equal in the version ordering). A concrete ``update`` field (``beta1``) is appended as a
      qualifier, so ``1.0.2`` + ``beta1`` means ``1.0.2-beta1``.
    * ``*`` with bounds                 -> every present bound must hold (inclusive/exclusive).
    * ``*`` without bounds              -> "all versions" (any version matches).
    * ``-`` (not applicable)            -> never matches an observed version.
    * unparseable on either side        -> ``uncomparable`` (not a match).
    """
    try:
        return _evaluate_rule(rule, observed_version)
    except Exception:  # noqa: BLE001 - a gate must fail closed, whatever the input was
        logger.exception("evaluate_rule failed; treating as no match")
        return RuleResult("no_match", "none", note="internal error")


def _evaluate_rule(rule: CpeRule, observed_version: object) -> RuleResult:
    observed = parse_version(observed_version)
    if observed is None:
        return RuleResult("uncomparable", "none", note="observed version cannot be ordered")
    if rule.has_embedded_wildcard:
        return RuleResult("uncomparable", "none", note="criteria contains an embedded wildcard")

    if rule.version == NA:
        return RuleResult("no_match", "not_applicable", note="criteria version is '-'")

    if rule.version != ANY:  # exact version
        wanted = rule.version
        if rule.update not in (ANY, NA):
            wanted = f"{rule.version}-{rule.update}"
        cmp = compare_versions(observed.raw, wanted)
        if cmp is None:
            same_text = observed.raw.strip().lower() == wanted.strip().lower()
            check = BoundCheck("version", wanted, True if same_text else None)
            return RuleResult("match" if same_text else "uncomparable", "exact", (check,))
        check = BoundCheck("version", wanted, cmp == 0)
        return RuleResult("match" if cmp == 0 else "no_match", "exact", (check,))

    bounds = rule.bounds
    if not bounds:
        return RuleResult("match", "any_version", note="criteria covers every version")

    checks: list[BoundCheck] = []
    for name, limit in bounds:
        cmp = compare_versions(observed.raw, limit)
        if cmp is None:
            checks.append(BoundCheck(name, limit, None))
            continue
        ok = {
            "start_including": cmp >= 0,
            "start_excluding": cmp > 0,
            "end_including": cmp <= 0,
            "end_excluding": cmp < 0,
        }[name]
        checks.append(BoundCheck(name, limit, ok))
    if any(c.satisfied is None for c in checks):
        return RuleResult("uncomparable", "range", tuple(checks), "a bound cannot be ordered")
    ok_all = all(c.satisfied for c in checks)
    return RuleResult("match" if ok_all else "no_match", "range", tuple(checks))


# ----------------------------------------------------------------------- configuration trees


def _kleene_and(values: list[Tri]) -> Tri:
    if not values:
        return "false"
    if "false" in values:
        return "false"
    return "unknown" if "unknown" in values else "true"


def _kleene_or(values: list[Tri]) -> Tri:
    if "true" in values:
        return "true"
    return "unknown" if "unknown" in values else "false"


def _negate(value: Tri) -> Tri:
    return {"true": "false", "false": "true", "unknown": "unknown"}[value]  # type: ignore[return-value]


@dataclass(slots=True)
class _Eval:
    value: Tri
    fired: list[FiredRule] = field(default_factory=list)
    conditions: list[str] = field(default_factory=list)
    uncomparable: bool = False


def _eval_node(rules: list[CpeRule], obs: Observation) -> _Eval:
    values: list[Tri] = []
    fired: list[FiredRule] = []
    conditions: list[str] = []
    uncomparable = False
    for rule in rules:
        if not rule.vulnerable:
            # "running on" / platform entry: we do not observe the platform, so it is a condition.
            values.append("unknown")
            conditions.append(rule.criteria)
        elif (rule.vendor, rule.product) != (obs.vendor, obs.product):
            values.append("false")  # a different product being vulnerable says nothing about ours
        else:
            result = evaluate_rule(rule, obs.version)
            uncomparable = uncomparable or result.status == "uncomparable"
            if result.status == "match":
                values.append("true")
                fired.append(
                    FiredRule(
                        rule.criteria,
                        rule.rule_id,
                        rule.config_index,
                        rule.node_index,
                        result.kind,
                        result.checks,
                    )
                )
            else:
                values.append("false")
    operator = (rules[0].node_operator or "OR").upper() if rules else "OR"
    value = _kleene_and(values) if operator == "AND" else _kleene_or(values)
    if rules and rules[0].node_negate:
        # Anything that fired inside a negated node is evidence of NOT being affected.
        return _Eval(_negate(value), [], conditions, uncomparable)
    return _Eval(value, fired, conditions, uncomparable)


def _eval_configuration(nodes: list[list[CpeRule]], obs: Observation) -> _Eval:
    evals = [_eval_node(node, obs) for node in nodes]
    operator = (nodes[0][0].config_operator or "OR").upper() if nodes and nodes[0] else "OR"
    values = [e.value for e in evals]
    value = _kleene_and(values) if operator == "AND" else _kleene_or(values)
    fired = [f for e in evals for f in e.fired]
    conditions = [c for e in evals if e.value == "unknown" for c in e.conditions]
    return _Eval(value, fired, conditions, any(e.uncomparable for e in evals))


def _group(rules: Sequence[CpeRule]) -> list[list[list[CpeRule]]]:
    """rules -> configurations -> nodes -> rules, ordered by their indexes."""
    tree: dict[int, dict[int, list[CpeRule]]] = {}
    for rule in rules:
        tree.setdefault(rule.config_index, {}).setdefault(rule.node_index, []).append(rule)
    return [[nodes[n] for n in sorted(nodes)] for _, nodes in sorted(tree.items())]


def match_cve(
    cve_id: str,
    rules: Sequence[CpeRule],
    vendor: object,
    product: object,
    version: object,
) -> Verdict:
    """Verdict for one CVE given all of its rules and an observed (vendor, product, version).

    Rules of the CVE: configurations are OR-ed together; inside a configuration the nodes are
    combined with the configuration operator, and the rules inside a node with the node operator
    (``negate`` flips the node). Product rules with ``vulnerable = true`` are evaluated against the
    observation; ``vulnerable = false`` entries ("running on" platforms) cannot be observed and
    become ``conditions``. A CVE matches only if at least one *vulnerable* rule of exactly the
    observed vendor/product fired.

    Never raises. Unknown or missing versions give ``needs_version``, never a match.
    """
    try:
        return _match_cve(cve_id, rules, vendor, product, version)
    except Exception:  # noqa: BLE001 - fail closed
        logger.exception("match_cve failed for %r; treating as no match", cve_id)
        return Verdict("no_match", str(cve_id), reason="internal error")


def _match_cve(
    cve_id: str, rules: Sequence[CpeRule], vendor: object, product: object, version: object
) -> Verdict:
    cve_id = str(cve_id)
    if is_unknown_version(version):
        return Verdict("needs_version", cve_id, reason="no concrete version was observed")
    obs = Observation(normalize_token(vendor), normalize_token(product), str(version).strip())
    if not obs.vendor or not obs.product:
        return Verdict("no_match", cve_id, reason="vendor or product missing")
    if parse_version(obs.version) is None:
        return Verdict("uncomparable", cve_id, reason="observed version cannot be ordered")

    best: _Eval | None = None
    saw_uncomparable = False
    for nodes in _group([r for r in rules if isinstance(r, CpeRule)]):
        result = _eval_configuration(nodes, obs)
        saw_uncomparable = saw_uncomparable or result.uncomparable
        if result.value == "false" or not result.fired:
            continue
        if result.value == "true":
            best = result
            break
        if best is None:
            best = result
    if best is None:
        if saw_uncomparable:
            return Verdict("uncomparable", cve_id, reason="a rule could not be compared")
        return Verdict("no_match", cve_id, reason="no configuration covers this version")
    return Verdict(
        "match",
        cve_id,
        tuple(best.fired),
        tuple(dict.fromkeys(best.conditions)) if best.value == "unknown" else (),
        "all configuration conditions met"
        if best.value == "true"
        else "product rule matched; platform conditions unverified",
    )

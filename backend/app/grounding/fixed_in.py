"""Fix guidance and the version-vs-range picture for a finding that has ALREADY passed the gate.

Everything here is derived from the NVD rule(s) that matched, never guessed, and it runs only after
the matcher and the gate have decided which CVEs apply: nothing in this module is imported by the
matcher, the lookup or the gate, and a test proves that breaking it cannot change which CVEs are
returned. It explains a verdict; it never makes one.

Input: the fired rules as plain dicts
``{"kind", "criteria", "checks": [{"bound", "limit", "satisfied"}]}``
(``bound`` is ``start_including``, ``start_excluding``, ``end_including``, ``end_excluding`` or
``version`` for an exact entry).
"""

from __future__ import annotations

from typing import Any

from app.grounding.versions import compare_versions, parse_version

DISTRO_CAVEAT = (
    "Distribution packages (Debian, Red Hat, Ubuntu and others) often backport security fixes "
    "without changing the upstream version number, so the observed version may already be patched "
    "even though the upstream range says it is affected."
)

STATUS_FIXED = "fixed_in"
STATUS_NONE_STATED = "no_fix_stated"
STATUS_UNKNOWN = "unknown"

_SCALE = 1000


def _bounds(rule: dict[str, Any]) -> dict[str, str]:
    return {
        c["bound"]: str(c["limit"]) for c in rule.get("checks", []) if c.get("limit") is not None
    }


def _newer(a: str, b: str) -> bool:
    """True when ``a`` is strictly newer than ``b`` (False when they cannot be ordered)."""
    result = compare_versions(a, b)
    return result is not None and result > 0


def derive_fixed_in(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """``{"status", "version", "text"}``: fixed in X / no fixed version stated / unknown."""
    ceilings: list[tuple[str, bool]] = []  # (version, True if the bound itself is already fixed)
    for rule in rules:
        bounds = _bounds(rule)
        if "end_excluding" in bounds:
            ceilings.append((bounds["end_excluding"], True))
        elif "end_including" in bounds:
            ceilings.append((bounds["end_including"], False))
        elif "version" in bounds and rule.get("kind") == "exact":
            ceilings.append((bounds["version"], False))
        else:
            # an open-ended or all-versions rule matched: NVD states no upper limit at all
            return {
                "status": STATUS_UNKNOWN,
                "version": None,
                "text": "unknown (the matched NVD range has no upper limit)",
            }
    if not ceilings:
        return {"status": STATUS_UNKNOWN, "version": None, "text": "unknown"}
    best_version, best_is_fix = ceilings[0]
    for version, is_fix in ceilings[1:]:
        if _newer(version, best_version) or (
            compare_versions(version, best_version) == 0 and not is_fix
        ):
            best_version, best_is_fix = version, is_fix
    if best_is_fix:
        return {
            "status": STATUS_FIXED,
            "version": best_version,
            "text": f"fixed in: {best_version} or later",
        }
    return {
        "status": STATUS_NONE_STATED,
        "version": best_version,
        "text": f"no fixed version stated in NVD; at least newer than {best_version}",
    }


def _scalar(version: str) -> float | None:
    parsed = parse_version(version)
    release = getattr(parsed, "release", None)
    if not release:
        return None
    parts = list(release[:4]) + [0] * (4 - len(release[:4]))
    return float(sum(int(p) * _SCALE ** (3 - i) for i, p in enumerate(parts)))


def _position(observed: str, lower: str | None, upper: str | None) -> float | None:
    """Where the observed version sits between the bounds, 0..1, when it can be computed."""
    if lower is None or upper is None:
        return None
    lo, hi, obs = _scalar(lower), _scalar(upper), _scalar(observed)
    if lo is None or hi is None or obs is None or hi <= lo:
        return None
    return max(0.0, min(1.0, (obs - lo) / (hi - lo)))


def _range_text(observed: str, rng: dict[str, Any]) -> str:
    if rng["exact"]:
        return f"Observed {observed} equals the single affected version {rng['lower']}."
    lower = (
        f"from {rng['lower']} ({'included' if rng['lower_inclusive'] else 'excluded'})"
        if rng["lower"]
        else "from the first release"
    )
    upper = (
        f"up to {rng['upper']} ({'included' if rng['upper_inclusive'] else 'excluded'})"
        if rng["upper"]
        else "with no upper limit"
    )
    return f"Observed {observed} lies in the affected range {lower} {upper}."


def build_range_bar(rules: list[dict[str, Any]], observed: str) -> dict[str, Any]:
    """Data for the version-vs-range bar: one entry per matched range, plus a text alternative."""
    ranges: list[dict[str, Any]] = []
    for rule in rules:
        bounds = _bounds(rule)
        exact = "version" in bounds and rule.get("kind") == "exact"
        lower = (
            bounds.get("version")
            if exact
            else bounds.get("start_including") or bounds.get("start_excluding")
        )
        upper = None if exact else bounds.get("end_including") or bounds.get("end_excluding")
        entry = {
            "exact": exact,
            "lower": lower,
            "lower_inclusive": exact or "start_including" in bounds,
            "upper": bounds.get("version") if exact else upper,
            "upper_inclusive": exact or "end_including" in bounds,
            "position": None if exact else _position(observed, lower, upper),
        }
        entry["text"] = _range_text(observed, entry)
        if entry not in ranges:
            ranges.append(entry)
    return {
        "observed": observed,
        "ranges": ranges,
        "text": " ".join(r["text"] for r in ranges) or f"Observed {observed}; no range recorded.",
        "schematic": "not to scale",
    }

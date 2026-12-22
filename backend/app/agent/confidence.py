"""Confidence is computed from evidence by code. The model's opinion is never asked for or read.

Five boolean indicators per finding, fixed weights (docs/SPEC.md section 6):

    indicator            weight   true when
    ------------------   ------   ------------------------------------------------------------
    product_identified    0.15    a rule recognised the technology in observed telemetry
    version_observed      0.25    a concrete version string was observed (telemetry or exposure)
    cpe_range_match       0.40    the CVE passed the rule-based CPE range match (the gate)
    exposure_confirmed    0.15    a third-party index independently lists the same product (and
                                  the same version when one is known)
    second_source         0.05    two different kinds of telemetry evidence (header, script, DOM
                                  marker, cookie) carry the same version

    confidence = sum(weight * indicator)          range 0.00 .. 1.00, rounded to 2 decimals

Properties the tests pin:

* monotone: switching an indicator on never lowers confidence;
* identified + versioned + range-matched = 0.80 = the stop threshold, so a CVE finding reaches the
  threshold exactly when the matcher confirmed it; exposure and a second source add to 1.00;
* a candidate without ``cpe_range_match`` is never a CVE finding, whatever its score
  (``can_be_cve_finding``); such a candidate tops out at 0.60.

Weights are held in whole percent so the sums are exact (no 0.7999999 comparisons).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

STOP_THRESHOLD: Final = 0.80

_WEIGHT_PERCENT: Final[dict[str, int]] = {
    "product_identified": 15,
    "version_observed": 25,
    "cpe_range_match": 40,
    "exposure_confirmed": 15,
    "second_source": 5,
}
WEIGHTS: Final[dict[str, float]] = {k: v / 100 for k, v in _WEIGHT_PERCENT.items()}
assert sum(_WEIGHT_PERCENT.values()) == 100  # noqa: S101 - import-time invariant


@dataclass(frozen=True, slots=True)
class Indicators:
    product_identified: bool = False
    version_observed: bool = False
    cpe_range_match: bool = False
    exposure_confirmed: bool = False
    second_source: bool = False

    def as_dict(self) -> dict[str, bool]:
        return {name: bool(getattr(self, name)) for name in _WEIGHT_PERCENT}


def compute_confidence(indicators: Indicators) -> float:
    percent = sum(w for name, w in _WEIGHT_PERCENT.items() if getattr(indicators, name))
    return percent / 100


def breakdown(indicators: Indicators) -> dict[str, dict[str, float | bool]]:
    """What goes on a review card: every indicator, its weight and whether it was true."""
    return {
        name: {"weight": WEIGHTS[name], "met": bool(getattr(indicators, name))}
        for name in _WEIGHT_PERCENT
    }


def can_be_cve_finding(indicators: Indicators) -> bool:
    """A CVE finding requires the rule-based range match; nothing else can substitute for it."""
    return indicators.cpe_range_match


def reaches_threshold(confidence: float) -> bool:
    return round(confidence, 2) >= STOP_THRESHOLD

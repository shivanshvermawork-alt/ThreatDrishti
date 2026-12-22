"""Score the pipeline on real sites whose true components are known. Pure functions, no I/O.

For every component a site truly runs, the outcome says what the system did with it:

``correct``          detected, and the version read equals the true version
``wrong``            detected, but the version read is not the true version (an error)
``not_observed``     detected, the true version is known, but the system reported no version
``unknown_correct``  the true version is hidden (``version: null``) and the system reported none
``unverifiable``     the true version is hidden but the system asserted one: cannot be judged
``missed``           the component was not detected at all

CVEs are compared with the independent oracle for the TRUE version (``expected``). Only components
with a ``correct`` version feed precision and recall. CVEs surfaced for a ``wrong`` version are
reported separately: they are what an error costs. Results are always labelled
"real sites, N sites, not a benchmark of arbitrary sites".
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

from .config import Site

OUTCOMES = ("correct", "wrong", "not_observed", "unknown_correct", "unverifiable", "missed")
BACKPORT_LABEL = "possible back-port false positives, unverified"
_DISTRO = re.compile(
    r"\((?:Ubuntu|Debian|CentOS|Red ?Hat|Fedora|Rocky|Alma|SUSE|openSUSE|Amazon|Oracle)[^)]*\)"
    r"|ubuntu|debian|\.el\d|~deb\d|\+deb\d|\.deb\b|\.rpm\b",
    re.IGNORECASE,
)


def label(site_count: int) -> str:
    return f"real sites, {site_count} site{'s' if site_count != 1 else ''}, not a benchmark of arbitrary sites"


@dataclass(frozen=True, slots=True)
class Expected:
    """The oracle's CVE set for one true component, or why there is none."""

    cves: frozenset[str] | None
    reason: str = ""


def distro_risk(telemetry: dict[str, Any]) -> str | None:
    """A sign that the server is a distribution package (fixes may be back-ported), or None."""
    headers = telemetry.get("headers", {}) or {}
    for name in ("server", "x-powered-by", "via"):
        match = _DISTRO.search(str(headers.get(name, "")))
        if match:
            return f"{name}: {headers[name]}"[:160]
    return None


def same_version(left: str | None, right: str | None) -> bool:
    def norm(value: str | None) -> str | None:
        return None if value is None else value.strip().lower().removeprefix("v")

    return norm(left) == norm(right)


def version_outcome(true_version: str | None, detected: bool, detected_version: str | None) -> str:
    if not detected:
        return "missed"
    if true_version is None:
        return "unknown_correct" if detected_version is None else "unverifiable"
    if detected_version is None:
        return "not_observed"
    return "correct" if same_version(true_version, detected_version) else "wrong"


def _prf(tp: int, fp: int, fn: int) -> dict[str, float | None]:
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and precision + recall
        else None
    )
    return {"precision": precision, "recall": recall, "f1": f1}


def score_component(
    product: str,
    true_version: str | None,
    source: str,
    detected: list[dict[str, Any]],
    surfaced: dict[str, dict[str, Any]],
    expected: Expected,
    names: dict[str, str],
) -> dict[str, Any]:
    match = next((d for d in detected if d.get("id") == product), None)
    detected_version = (match or {}).get("version") or None
    outcome = version_outcome(true_version, match is not None, detected_version)
    display = names.get(product, product)
    mine = {cve for cve, info in surfaced.items() if info.get("technology") == display}
    entry: dict[str, Any] = {
        "product": product,
        "true_version": true_version,
        "source_of_truth": source,
        "detected": match is not None,
        "detected_version": detected_version,
        "version_outcome": outcome,
        "surfaced_cves": sorted(mine),
        "expected_cves": None if expected.cves is None else len(expected.cves),
        "oracle_note": expected.reason or None,
    }
    truth = expected.cves
    if outcome == "correct":
        if truth is None:
            entry["cve_scoring"] = "not measured: " + (expected.reason or "no oracle data")
        else:
            tp, fp, fn = len(mine & truth), len(mine - truth), len(truth - mine)
            entry["cve_scoring"] = {"tp": tp, "fp": fp, "fn": fn, **_prf(tp, fp, fn)}
            entry["false_positive_cves"] = sorted(mine - truth)
            entry["missed_cves"] = sorted(truth - mine)
    elif outcome == "wrong":
        entry["cve_scoring"] = "not scored: the version was misread"
        entry["misread"] = {
            "surfaced_for_misread_version": len(mine),
            "of_which_in_true_version_set": None if truth is None else len(mine & truth),
            "not_in_true_version_set": None if truth is None else len(mine - truth),
            "expected_for_true_version": None if truth is None else len(truth),
        }
    elif outcome in ("not_observed", "missed", "unknown_correct"):
        entry["cve_scoring"] = "not scored: no version was reported"
        entry["not_surfaced_expected"] = None if truth is None else len(truth)
        if mine:
            entry["anomaly"] = "CVEs were surfaced although no version was reported"
    else:
        entry["cve_scoring"] = "not scored: the true version is not known"
    return entry


def score_site(
    site: Site,
    telemetry: dict[str, Any],
    detected: list[dict[str, Any]],
    surfaced: dict[str, dict[str, Any]],
    expected: dict[str, Expected],
    names: dict[str, str],
) -> dict[str, Any]:
    components = [
        score_component(
            c.product,
            c.version,
            c.source_of_truth,
            detected,
            surfaced,
            expected.get(c.product, Expected(None, "no oracle result for this product")),
            names,
        )
        for c in site.true_components
    ]
    declared = {c.product for c in site.true_components}
    risk = distro_risk(telemetry)
    return {
        "site": site.name,
        "url": site.url,
        "owner_permission": site.owner_permission,
        "status": "scored",
        "components": components,
        "undeclared_detections": [d for d in detected if d.get("id") not in declared],
        "exposes_version": any(d.get("version") for d in detected),
        "distro_backport_risk": (
            {"sign": risk, "note": f"surfaced CVEs for this site are {BACKPORT_LABEL}"}
            if risk
            else None
        ),
        "surfaced_total": len(surfaced),
        "notes": site.notes or None,
    }


def not_scored(site: Site, status: str) -> dict[str, Any]:
    """A site that produced no telemetry (robots.txt, network error ...): listed, never scored."""
    return {
        "site": site.name,
        "url": site.url,
        "owner_permission": site.owner_permission,
        "status": status,
        "components": [],
        "undeclared_detections": [],
        "exposes_version": False,
        "distro_backport_risk": None,
        "surfaced_total": 0,
        "notes": site.notes or None,
    }


def aggregate(sites: list[dict[str, Any]]) -> dict[str, Any]:
    scored = [s for s in sites if s["status"] == "scored"]
    outcomes: Counter[str] = Counter()
    tp = fp = fn = 0
    measured_components = 0
    misread_total = misread_outside_truth = 0
    for site in scored:
        for comp in site["components"]:
            outcomes[comp["version_outcome"]] += 1
            scoring = comp.get("cve_scoring")
            if isinstance(scoring, dict):
                measured_components += 1
                tp, fp, fn = tp + scoring["tp"], fp + scoring["fp"], fn + scoring["fn"]
            misread = comp.get("misread")
            if misread:
                misread_total += misread["surfaced_for_misread_version"]
                misread_outside_truth += misread["not_in_true_version_set"] or 0
    components = sum(outcomes.values())
    with_version = sum(1 for s in scored if s["exposes_version"])
    return {
        "label": label(len(sites)),
        "sites_listed": len(sites),
        "sites_scored": len(scored),
        "sites_not_scored": {s["site"]: s["status"] for s in sites if s["status"] != "scored"},
        "components": components,
        "version_outcomes": {name: outcomes.get(name, 0) for name in OUTCOMES},
        "detected_components": sum(outcomes[o] for o in OUTCOMES if o != "missed"),
        "coverage_sites_exposing_a_version": (
            {"sites": with_version, "of": len(scored), "share": with_version / len(scored)}
            if scored
            else None
        ),
        "micro": {
            "components_with_correct_version": measured_components,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            **_prf(tp, fp, fn),
        },
        "misread_version_cost": {
            "cves_surfaced_for_misread_versions": misread_total,
            "of_which_not_in_the_true_version_set": misread_outside_truth,
        },
        "distro_backport_risk_sites": [s["site"] for s in scored if s["distro_backport_risk"]],
    }

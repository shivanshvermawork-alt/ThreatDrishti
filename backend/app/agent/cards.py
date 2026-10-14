"""Read-side helpers for findings: what a review card and an advisory show beyond the DB columns.

The ``Finding`` table has no column for the matched rule, the CVSS score or the NVD data timestamp
(adding columns would break existing databases, which have no migrations). The agent therefore
stores them inside the ``evidence`` JSON, in the ``nvd_rule`` and ``observation`` items, and these
helpers read them back. Nothing here is computed again: it is what the matcher and NVD said when
the finding was created.
"""

from __future__ import annotations

from typing import Any

from app.models import Finding

KIND_NVD_RULE = "nvd_rule"
KIND_OBSERVATION = "observation"
KIND_RISK = "risk"


def evidence_item(evidence: list[Any], kind: str) -> dict[str, Any]:
    for item in evidence or []:
        if isinstance(item, dict) and item.get("kind") == kind:
            return item
    return {}


def card_details(finding: Finding) -> dict[str, Any]:
    """Fields derived from the stored evidence: CVSS, matched rule, NVD timestamp, page URL."""
    rule = evidence_item(finding.evidence, KIND_NVD_RULE)
    observation = evidence_item(finding.evidence, KIND_OBSERVATION)
    risk = evidence_item(finding.evidence, KIND_RISK)
    return {
        "cvss_v3_score": rule.get("cvss_v3_score"),
        "cvss_v3_vector": rule.get("cvss_v3_vector"),
        "matched_rule": rule.get("matched_rule"),
        "fixed_in": rule.get("fixed_in")
        or {"status": "unknown", "version": None, "text": "unknown"},
        "range_bar": rule.get("range_bar"),
        "nvd_data_as_of": rule.get("nvd_data_as_of"),
        "cve_published": rule.get("cve_published"),
        "risk": {
            "kev": risk.get("kev") or {"status": "no_data", "text": "no KEV data loaded"},
            "epss": risk.get("epss") or {"status": "no_data", "text": "no EPSS data"},
        },
        "target_url": observation.get("url"),
        "observed_at": observation.get("captured_at"),
    }

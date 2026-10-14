"""Risk context for ONE finding that already passed the gate, and the display order built on it.

This module is read-only and is imported only by the code that builds review cards and exports.
The matcher, the lookup, the gate and the tools never import it, and a test enforces that, so the
data can explain and order findings but can never add, remove or change one.

Missing data is stated, never turned into a number or into reassurance:

* KEV ``no_data``    - the catalog was never loaded here;
* KEV ``not_listed`` - the catalog was loaded and does not list the CVE "as of <catalog date>"
  (this is not a statement that nobody exploits it);
* EPSS ``no_data``   - no score is stored for the CVE (not zero).
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.models import Epss, Kev, RiskSyncState

KEV_EXPLAINER = (
    "CISA's Known Exploited Vulnerabilities catalog lists flaws that have been exploited in real "
    "attacks."
)
EPSS_EXPLAINER = (
    "EPSS is a statistical estimate of the probability that a flaw will be exploited in the "
    "next 30 days; it is an estimate, not a verdict."
)

NO_DATA_KEV: dict[str, Any] = {"status": "no_data", "text": "no KEV data loaded"}
NO_DATA_EPSS: dict[str, Any] = {"status": "no_data", "text": "no EPSS data"}


def no_data() -> dict[str, Any]:
    return {"kev": dict(NO_DATA_KEV), "epss": dict(NO_DATA_EPSS)}


def risk_for(engine: Engine, cve_id: str) -> dict[str, Any]:
    """KEV and EPSS facts for one CVE with their as-of dates. Never raises for missing data."""
    cve = cve_id.upper()
    with Session(engine) as session:
        kev_state = session.get(RiskSyncState, "kev")
        epss_state = session.get(RiskSyncState, "epss")
        kev = session.get(Kev, cve)
        epss = session.get(Epss, cve)
        if kev_state is None:
            kev_part: dict[str, Any] = dict(NO_DATA_KEV)
        elif kev is not None:
            kev_part = {
                "status": "listed",
                "date_added": kev.date_added,
                "due_date": kev.due_date,
                "ransomware": kev.known_ransomware_use,
                "name": kev.name,
                "catalog_as_of": kev_state.as_of,
                "text": f"in the CISA KEV catalog (added {kev.date_added or 'date unknown'})",
            }
        else:
            kev_part = {
                "status": "not_listed",
                "catalog_as_of": kev_state.as_of,
                "text": f"not in the CISA KEV catalog as of {kev_state.as_of or 'the last sync'}",
            }
        if epss is None:
            epss_part: dict[str, Any] = dict(NO_DATA_EPSS)
        else:
            epss_part = {
                "status": "scored",
                "score": epss.score,
                "percentile": epss.percentile,
                "score_date": epss.score_date or (epss_state.as_of if epss_state else None),
                "text": f"EPSS {epss.score:.3f} (percentile {epss.percentile * 100:.1f})",
            }
    return {"kev": kev_part, "epss": epss_part}


# --------------------------------------------------------------------------- ordering


def risk_sort_key(card: dict[str, Any]) -> tuple[int, float, float, str]:
    """Deterministic display order: KEV first, then EPSS percentile, then CVSS, then CVE id.

    Entries without data sort after entries with data at every level (they are never ranked as 0).
    The key only orders cards that exist; it never decides which cards exist.
    """
    risk = card.get("risk") or {}
    listed = (risk.get("kev") or {}).get("status") == "listed"
    percentile = (risk.get("epss") or {}).get("percentile")
    cvss = card.get("cvss_v3_score")
    return (
        0 if listed else 1,
        -(percentile if isinstance(percentile, int | float) else -1.0),
        -(cvss if isinstance(cvss, int | float) else -1.0),
        str(card.get("cve_id") or card.get("finding_id") or ""),
    )


def rank_by_risk(cards: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(cards, key=risk_sort_key)

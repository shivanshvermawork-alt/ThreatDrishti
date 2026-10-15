"""Database side of the CVE verdict rule: candidate selection + the pure matcher.

Procedure (docs/SPEC.md section 5):
  1. candidates = CVEs having a ``vulnerable`` cpe_match row with EXACTLY the same vendor and
     product (string equality on the indexed columns, no fuzzy matching);
  2. ``Rejected`` CVEs are dropped;
  3. every candidate's full rule set (all configuration nodes, including platform entries) goes
     through ``cpe_matcher.match_cve``;
  4. only ``status == "match"`` verdicts are returned.

This module is synchronous and reads the local database only. It never touches the network.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app.grounding.cpe_matcher import (
    CpeRule,
    Verdict,
    is_unknown_version,
    match_cve,
    normalize_token,
)
from app.models import CpeMatch, Cve, NvdSyncState

_CHUNK = 500
_REJECTED = ("rejected", "reject")


@dataclass(frozen=True, slots=True)
class CveHit:
    cve: Cve
    verdict: Verdict


@dataclass(frozen=True, slots=True)
class LookupResult:
    status: str  # "ok" | "needs_version" | "no_data"
    hits: tuple[CveHit, ...] = ()
    total_matches: int = 0
    uncomparable_count: int = 0
    candidate_count: int = 0
    product_in_database: bool = False
    nvd_data_as_of: datetime | None = None


def _chunks(items: Sequence[str]) -> Iterable[Sequence[str]]:
    for i in range(0, len(items), _CHUNK):
        yield items[i : i + _CHUNK]


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _sort_key(hit: CveHit) -> tuple[float, str]:
    score = hit.cve.cvss_v3_score
    return (-(score if score is not None else -1.0), hit.cve.id)


def load_rules(session: Session, cve_ids: Sequence[str]) -> dict[str, list[CpeRule]]:
    rules: dict[str, list[CpeRule]] = defaultdict(list)
    for chunk in _chunks(list(cve_ids)):
        rows = session.execute(select(CpeMatch).where(CpeMatch.cve_id.in_(chunk))).scalars()  # type: ignore[attr-defined]
        for row in rows:
            rule = CpeRule.from_row(row)
            if rule is not None:
                rules[row.cve_id].append(rule)
    return rules


def sync_state(session: Session, vendor: str, product: str) -> NvdSyncState | None:
    return session.get(NvdSyncState, (vendor, product))


def lookup_cves(
    engine: Engine,
    vendor: object,
    product: object,
    version: object,
    *,
    max_results: int | None = None,
    offset: int = 0,
) -> LookupResult:
    """All CVEs whose NVD configuration data covers (vendor, product, version)."""
    vendor_t, product_t = normalize_token(vendor), normalize_token(product)
    with Session(engine) as session:
        state = sync_state(session, vendor_t, product_t) if vendor_t and product_t else None
        known = state is not None
        as_of = _as_utc(state.synced_at) if state else None
        if not vendor_t or not product_t:
            return LookupResult("no_data")
        if is_unknown_version(version):
            return LookupResult("needs_version", product_in_database=known, nvd_data_as_of=as_of)

        candidate_ids = list(
            session.execute(
                select(CpeMatch.cve_id)
                .join(Cve, Cve.id == CpeMatch.cve_id)
                .where(
                    CpeMatch.vendor == vendor_t,  # type: ignore[arg-type]
                    CpeMatch.product == product_t,  # type: ignore[arg-type]
                    CpeMatch.vulnerable == True,  # type: ignore[arg-type]  # noqa: E712
                    func.lower(func.coalesce(Cve.vuln_status, "")).not_in(_REJECTED),
                )
                .distinct()
            ).scalars()
        )
        if not known:
            known = bool(candidate_ids)
        rules = load_rules(session, candidate_ids)
        cves = {
            c.id: c
            for chunk in _chunks(candidate_ids)
            for c in session.execute(select(Cve).where(Cve.id.in_(chunk))).scalars()  # type: ignore[attr-defined]
        }
        for cve in cves.values():
            session.expunge(cve)

    hits: list[CveHit] = []
    uncomparable = 0
    for cve_id in candidate_ids:
        verdict = match_cve(cve_id, rules.get(cve_id, []), vendor_t, product_t, version)
        if verdict.status == "match" and cve_id in cves:
            hits.append(CveHit(cves[cve_id], verdict))
        elif verdict.status == "uncomparable":
            uncomparable += 1
    hits.sort(key=_sort_key)
    total = len(hits)
    if max_results is not None or offset:
        hits = hits[offset : None if max_results is None else offset + max_results]
    return LookupResult(
        "ok" if known else "no_data",
        tuple(hits),
        total,
        uncomparable,
        len(candidate_ids),
        known,
        as_of,
    )


def verify_cve(
    engine: Engine, cve_id: object, vendor: object, product: object, version: object
) -> tuple[Cve | None, Verdict]:
    """The gate's question: does this CVE exist locally AND match the observation by rule?"""
    if not isinstance(cve_id, str) or not cve_id.strip():
        return None, Verdict("no_match", str(cve_id), reason="not a CVE id")
    cve_id = cve_id.strip().upper()
    with Session(engine) as session:
        cve = session.get(Cve, cve_id)
        if cve is None:
            return None, Verdict("no_match", cve_id, reason="CVE not in the local NVD database")
        session.expunge(cve)
        if (cve.vuln_status or "").lower() in _REJECTED:
            return cve, Verdict("no_match", cve_id, reason="CVE is rejected in NVD")
        rules = load_rules(session, [cve_id]).get(cve_id, [])
    return cve, match_cve(cve_id, rules, vendor, product, version)

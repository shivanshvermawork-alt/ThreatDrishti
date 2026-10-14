"""The CVE gate: the last line before a CVE can become a finding (docs/SPEC.md section 5).

Any CVE id that appears anywhere - the model's text, a page, a third-party "vulnerability hint", or
even the tool output itself - is only a CANDIDATE. It becomes a finding only if

  1. it exists in the local ``cve`` table (and is not Rejected in NVD), AND
  2. the rule-based CPE matcher says it applies to a product and version that CODE observed
     (fingerprinting or third-party exposure data - never a value the model supplied).

Everything else is dropped and recorded in the append-only audit log as ``rejected_candidate``,
with where it came from and why. Severity, CVSS and the list of CVEs are copied from the database
afterwards; the model contributes only explanation text.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Engine

from app.db import write_audit
from app.grounding.cpe_matcher import Verdict
from app.grounding.nvd_lookup import verify_cve
from app.models import Cve

CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.IGNORECASE)
MAX_CANDIDATES = 2000

# Where a candidate came from (logged with every rejection).
ORIGIN_NVD_TOOL = "nvd_tool"
ORIGIN_LLM = "llm_text"
ORIGIN_TELEMETRY = "telemetry"
ORIGIN_HINT = "provider_hint"


@dataclass(frozen=True, slots=True)
class ObservedProduct:
    """A (vendor, product, version) that code observed. The only things a CVE may be matched to."""

    technology_id: str
    technology_name: str
    vendor: str
    product: str
    version: str
    source: str  # "fingerprint" | "exposure"


@dataclass(frozen=True, slots=True)
class Candidate:
    cve_id: str
    origin: str


@dataclass(slots=True)
class GatedCve:
    cve: Cve
    verdict: Verdict
    observed: ObservedProduct
    origins: set[str] = field(default_factory=set)


@dataclass(frozen=True, slots=True)
class Rejected:
    cve_id: str
    origin: str
    reason: str


@dataclass(slots=True)
class GateOutcome:
    accepted: dict[str, GatedCve] = field(default_factory=dict)
    rejected: list[Rejected] = field(default_factory=list)


def extract_cve_ids(text: Any) -> list[str]:
    """CVE ids mentioned in ``text``, upper-cased and in order of first appearance."""
    if not isinstance(text, str):
        return []
    seen: dict[str, None] = {}
    for match in CVE_ID.finditer(text):
        seen.setdefault(match.group(0).upper(), None)
    return list(seen)


def gate_candidates(
    engine: Engine, candidates: Iterable[Candidate], observed: list[ObservedProduct]
) -> GateOutcome:
    """Verify every candidate id against the database and the matcher. Never raises."""
    outcome = GateOutcome()
    by_id: dict[str, set[str]] = {}
    for count, candidate in enumerate(candidates):
        if count >= MAX_CANDIDATES:
            break
        by_id.setdefault(str(candidate.cve_id).strip().upper(), set()).add(candidate.origin)

    for cve_id, origins in by_id.items():
        if not CVE_ID.fullmatch(cve_id):
            outcome.rejected.extend(
                Rejected(cve_id[:40], o, "not a CVE id") for o in sorted(origins)
            )
            continue
        reason = "no observed product and version to match against"
        accepted: GatedCve | None = None
        for product in observed:
            cve, verdict = verify_cve(
                engine, cve_id, product.vendor, product.product, product.version
            )
            if cve is None:
                reason = verdict.reason
                break  # not in the database: no product can rescue it
            if verdict.matched:
                accepted = GatedCve(cve, verdict, product, set(origins))
                break
            reason = (
                f"does not apply to the observed {product.technology_name} {product.version} "
                f"({verdict.status}: {verdict.reason})"
            )
        if accepted is not None:
            outcome.accepted[cve_id] = accepted
        else:
            outcome.rejected.extend(Rejected(cve_id, o, reason) for o in sorted(origins))
    return outcome


def audit_rejections(
    engine: Engine,
    rejected: Iterable[Rejected],
    *,
    project_id: str | None,
    session_id: str | None,
) -> int:
    """One ``rejected_candidate`` audit row per dropped candidate. Returns how many."""
    count = 0
    for item in rejected:
        write_audit(
            engine,
            actor="agent",
            action="rejected_candidate",
            detail={"cve_id": item.cve_id, "origin": item.origin, "reason": item.reason[:300]},
            project_id=project_id,
            session_id=session_id,
        )
        count += 1
    return count


def scrub_unverified_ids(text: str, allowed: set[str]) -> tuple[str, list[str]]:
    """Replace CVE ids in ``text`` that are not in ``allowed``. Returns (text, removed ids)."""
    removed: list[str] = []

    def sub(match: re.Match[str]) -> str:
        cve_id = match.group(0).upper()
        if cve_id in allowed:
            return cve_id
        removed.append(cve_id)
        return "[unverified CVE id removed]"

    return CVE_ID.sub(sub, text), removed

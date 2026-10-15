"""nvd_cve_search - the CVE verdict rule (docs/SPEC.md section 5) as a read-only tool.

Reads the local NVD mirror only and never makes a network call; the mirror is filled by
``python -m app.nvd sync`` through ``app/clients/nvd_client.py``. The matching itself is the pure
function ``app.grounding.cpe_matcher.match_cve``: no model is involved in deciding what is returned.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.db import run_db
from app.grounding.nvd_lookup import CveHit, lookup_cves
from app.tools.registry import ToolInput, ToolOutput, ToolSpec
from app.tools.runtime import get_runtime

NAME = "nvd_cve_search"
SOURCE = "nvd_local"


class NvdSearchInput(ToolInput):
    vendor: str = Field(min_length=1, max_length=100)
    product: str = Field(min_length=1, max_length=100)
    version: str = Field(min_length=1, max_length=100)
    # Internal paging: the agent loop always retrieves every match (it pages until it has them all),
    # and the model is never shown or asked for these two arguments.
    max_results: int = Field(default=1000, ge=1, le=5000, json_schema_extra={"x-internal": True})
    offset: int = Field(default=0, ge=0, le=1_000_000, json_schema_extra={"x-internal": True})


class VersionRange(BaseModel):
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None


class BoundEvidence(BaseModel):
    bound: str
    limit: str
    satisfied: bool | None


class MatchedRule(BaseModel):
    """The cpe_match row that fired and the comparisons that made it fire."""

    criteria: str
    rule_id: int | None
    kind: str
    checks: list[BoundEvidence]


class CveMatch(BaseModel):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    cvss_v3_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: str | None = None
    published: datetime | None = None
    summary: str
    matched_criteria: str
    version_range: VersionRange
    matched_rule: MatchedRule
    unverified_conditions: list[str] = Field(default_factory=list)
    source: Literal["nvd_local"] = SOURCE


class NvdSearchOutput(ToolOutput):
    lookup_status: Literal["ok", "needs_version", "no_data"] = "ok"
    matches: list[CveMatch] = Field(default_factory=list)
    total_matches: int = 0
    offset: int = 0
    truncated: bool = False  # more matches remain after this page
    uncomparable_candidates: int = 0
    product_in_database: bool = False
    source: Literal["nvd_local"] = SOURCE
    nvd_data_as_of: datetime | None = None


def to_match(hit: CveHit) -> CveMatch:
    verdict = hit.verdict
    fired = verdict.fired[0]
    rule_range = VersionRange()
    for check in fired.checks:
        if check.bound in VersionRange.model_fields:
            setattr(rule_range, check.bound, check.limit)
    return CveMatch(
        cve_id=hit.cve.id,
        cvss_v3_score=hit.cve.cvss_v3_score,
        severity=hit.cve.cvss_v3_severity,
        published=hit.cve.published,
        summary=hit.cve.description,
        matched_criteria=fired.criteria,
        version_range=rule_range,
        matched_rule=MatchedRule(
            criteria=fired.criteria,
            rule_id=fired.rule_id,
            kind=fired.kind,
            checks=[
                BoundEvidence(bound=c.bound, limit=c.limit, satisfied=c.satisfied)
                for c in fired.checks
            ],
        ),
        unverified_conditions=list(verdict.conditions),
    )


async def nvd_cve_search(args: NvdSearchInput) -> NvdSearchOutput:
    runtime = get_runtime()
    result = await run_db(
        lookup_cves,
        runtime.engine,
        args.vendor,
        args.product,
        args.version,
        max_results=args.max_results,
        offset=args.offset,
    )
    now = datetime.now(UTC)
    message: str | None = None
    if result.status == "needs_version":
        message = "No concrete version was given; a CVE is never matched without one."
    elif result.status == "no_data":
        message = (
            f"{args.vendor}:{args.product} is not in the local NVD database. This is NOT the same "
            "as 'no vulnerabilities'; run `python -m app.nvd sync` for this product."
        )
    elif result.uncomparable_count:
        message = (
            f"{result.uncomparable_count} candidate CVE(s) use version strings that cannot be "
            "ordered and were not matched."
        )
    return NvdSearchOutput(
        status="ok",
        message=message,
        lookup_status=result.status,  # type: ignore[arg-type]
        matches=[to_match(hit) for hit in result.hits],
        total_matches=result.total_matches,
        offset=args.offset,
        truncated=args.offset + len(result.hits) < result.total_matches,
        uncomparable_candidates=result.uncomparable_count,
        product_in_database=result.product_in_database,
        nvd_data_as_of=result.nvd_data_as_of,
        mode="local",
        fetched_at=now,
    )


SPEC = ToolSpec(
    name=NAME,
    description=(
        "Return CVEs whose NVD configuration data covers a product and version, using a "
        "rule-based CPE version-range match over the local NVD database. No network access. "
        "Results are complete: the system retrieves every matching CVE (total_matches is the full "
        "count), so there is nothing to page or limit; you only ever see a short sample."
    ),
    read_only=True,
    sends_packets_to_target=False,
    input_model=NvdSearchInput,
    output_model=NvdSearchOutput,
    handler=nvd_cve_search,
    data_sources=("local NVD 2.0 SQLite mirror",),
)

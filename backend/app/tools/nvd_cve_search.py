"""nvd_cve_search - STUB (Phase 1). Real implementation arrives in Phase 2.

Phase 2 implements the CVE verdict rule (docs/SPEC.md section 5) over the local NVD 2.0 mirror.
This tool makes no network calls at all; the mirror is filled by a separate sync job.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from app.tools.registry import ToolInput, ToolOutput, ToolSpec

NAME = "nvd_cve_search"


class NvdSearchInput(ToolInput):
    vendor: str = Field(min_length=1, max_length=100)
    product: str = Field(min_length=1, max_length=100)
    version: str = Field(min_length=1, max_length=100)
    max_results: int = Field(default=25, ge=1, le=100)


class VersionRange(BaseModel):
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None


class CveMatch(BaseModel):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    cvss_v3_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: str | None = None
    published: datetime
    summary: str
    matched_criteria: str
    version_range: VersionRange


class NvdSearchOutput(ToolOutput):
    matches: list[CveMatch] = Field(default_factory=list)
    nvd_data_as_of: datetime | None = None


async def nvd_cve_search(args: NvdSearchInput) -> NvdSearchOutput:
    return NvdSearchOutput(
        status="not_implemented",
        message=ToolOutput.NOT_IMPLEMENTED_MESSAGE.format(tool=NAME),
    )


SPEC = ToolSpec(
    name=NAME,
    description=(
        "Return CVEs whose NVD configuration data covers a product and version, using a "
        "rule-based CPE version-range match over the local NVD database. No network access."
    ),
    read_only=True,
    sends_packets_to_target=False,
    input_model=NvdSearchInput,
    output_model=NvdSearchOutput,
    handler=nvd_cve_search,
    data_sources=("local NVD 2.0 SQLite mirror",),
)

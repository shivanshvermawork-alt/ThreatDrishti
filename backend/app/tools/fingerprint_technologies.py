"""fingerprint_technologies - STUB (Phase 1). Real implementation arrives in Phase 2.

Pure local computation over telemetry the browser already captured: no network access at all.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.tools.registry import ToolInput, ToolOutput, ToolSpec

NAME = "fingerprint_technologies"


class FingerprintInput(ToolInput):
    url: str = Field(min_length=1, max_length=2048)
    headers: dict[str, str] = Field(default_factory=dict, max_length=100)
    script_urls: list[str] = Field(default_factory=list, max_length=200)
    dom_markers: list[str] = Field(default_factory=list, max_length=200)

    def scope_targets(self) -> list[str]:
        return [self.url]


class Evidence(BaseModel):
    source: Literal["header", "script", "dom"]
    detail: str


class Technology(BaseModel):
    name: str
    version: str | None = None
    category: str
    cpe_candidate: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)


class FingerprintOutput(ToolOutput):
    technologies: list[Technology] = Field(default_factory=list)


async def fingerprint_technologies(args: FingerprintInput) -> FingerprintOutput:
    return FingerprintOutput(
        status="not_implemented",
        message=ToolOutput.NOT_IMPLEMENTED_MESSAGE.format(tool=NAME),
    )


SPEC = ToolSpec(
    name=NAME,
    description=(
        "Identify web technologies and versions from response headers, script URLs and page "
        "markers that the browser already captured. Local analysis only."
    ),
    read_only=True,
    sends_packets_to_target=False,
    input_model=FingerprintInput,
    output_model=FingerprintOutput,
    handler=fingerprint_technologies,
    data_sources=("captured telemetry (input)", "bundled signature file"),
)

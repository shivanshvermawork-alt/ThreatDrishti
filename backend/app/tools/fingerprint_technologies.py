"""fingerprint_technologies - identify technologies from telemetry the browser already captured.

Pure local computation (``app.recon.fingerprint``): it opens no connection of any kind. A version
is reported only if the evidence contains one; the output also carries the vendor/product pairs
that ``nvd_cve_search`` should try for each technology.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.recon.fingerprint import cpe_string, detect
from app.recon.retire_js import detect_js_libraries
from app.tools.registry import ToolInput, ToolOutput, ToolSpec

NAME = "fingerprint_technologies"
SOURCE = "local_rules"


class FingerprintInput(ToolInput):
    url: str = Field(min_length=1, max_length=2048)
    headers: dict[str, str] = Field(default_factory=dict, max_length=100)
    script_urls: list[str] = Field(default_factory=list, max_length=200)
    dom_markers: list[str] = Field(default_factory=list, max_length=200)
    cookie_names: list[str] = Field(default_factory=list, max_length=100)
    """Cookie NAMES only (never values); the extension never sends cookie values."""

    def scope_targets(self) -> list[str]:
        return [self.url]


class Evidence(BaseModel):
    source: Literal["header", "script", "dom", "cookie"]
    detail: str
    weight: float = Field(ge=0.0, le=1.0)
    rule_id: str
    version: str | None = None


class CpeCandidate(BaseModel):
    vendor: str
    product: str


class Technology(BaseModel):
    id: str
    name: str
    version: str | None = None
    category: str
    confidence: float = Field(ge=0.0, le=1.0)
    """Identification confidence from the evidence (noisy-OR of rule weights), not a CVE score."""
    cpe_candidates: list[CpeCandidate] = Field(default_factory=list)
    cpe_candidate: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class JsAdvisory(BaseModel):
    severity: str
    cves: list[str] = Field(default_factory=list)
    summary: str = ""


class JsLibrary(BaseModel):
    """A JavaScript library read from a script URL, with Retire.js's advisories for that version.

    These are hints from a third-party list, NOT verified findings: the CVE gate still decides
    which CVE ids may be shown, and nothing here is checked against the NVD snapshot.
    """

    library: str
    version: str
    url: str
    verified: bool = False
    advisories: list[JsAdvisory] = Field(default_factory=list)


class FingerprintOutput(ToolOutput):
    technologies: list[Technology] = Field(default_factory=list)
    js_libraries: list[JsLibrary] = Field(default_factory=list)


async def fingerprint_technologies(args: FingerprintInput) -> FingerprintOutput:
    found = detect(args.headers, args.script_urls, args.dom_markers, args.cookie_names)
    technologies = []
    for detection in found:
        pairs = detection.tech.cpe
        technologies.append(
            Technology(
                id=detection.tech.id,
                name=detection.tech.name,
                version=detection.version,
                category=detection.tech.category,
                confidence=detection.confidence,
                cpe_candidates=[CpeCandidate(vendor=v, product=p) for v, p in pairs],
                cpe_candidate=cpe_string(pairs[0][0], pairs[0][1], detection.version)
                if pairs
                else None,
                evidence=[
                    Evidence(
                        source=e.source,  # type: ignore[arg-type]
                        detail=e.detail,
                        weight=e.weight,
                        rule_id=e.rule_id,
                        version=e.version,
                    )
                    for e in detection.evidence
                ],
                notes=detection.notes,
            )
        )
    js_libraries = [
        JsLibrary(
            library=d.library,
            version=d.version,
            url=d.url,
            advisories=[
                JsAdvisory(severity=a.severity, cves=list(a.cves), summary=a.summary[:200])
                for a in d.advisories[:20]
            ],
        )
        for d in detect_js_libraries(args.script_urls)
    ]
    return FingerprintOutput(
        status="ok",
        source=SOURCE,
        mode="local",
        fetched_at=datetime.now(UTC),
        technologies=technologies,
        js_libraries=js_libraries,
        message=None
        if technologies or js_libraries
        else "No known technology was recognised in this telemetry.",
    )


SPEC = ToolSpec(
    name=NAME,
    description=(
        "Identify web technologies and versions from response headers, script URLs, cookie names "
        "and page markers that the browser already captured. Local analysis only; reports a "
        "version only when the evidence contains one."
    ),
    read_only=True,
    sends_packets_to_target=False,
    input_model=FingerprintInput,
    output_model=FingerprintOutput,
    handler=fingerprint_technologies,
    data_sources=("captured telemetry (input)", "bundled signature file"),
)

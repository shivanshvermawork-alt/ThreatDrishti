"""Facts about one agent run, derived by CODE from tool results (never from model text).

* ``observed_products``: the (vendor, product, version) tuples a CVE may be matched against. They
  come from fingerprinting and, for a technology with no observed version, from what a third-party
  exposure index reports for the same product. The model cannot add one.
* hypotheses: technologies that could still produce CVE findings (they have CPE candidates). A
  hypothesis is *open* until its observed versions were checked against NVD, or - for a technology
  without a version - until the only tool that could supply one (exposure) was tried.
* indicators for the confidence calculator.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.agent.confidence import Indicators
from app.grounding.gate import ObservedProduct
from app.grounding.versions import parse_version


@dataclass(slots=True)
class Tech:
    id: str
    name: str
    version: str | None
    category: str
    confidence: float
    cpe_pairs: list[tuple[str, str]]
    evidence: list[dict[str, Any]]
    notes: list[str]

    @classmethod
    def from_output(cls, item: dict[str, Any]) -> Tech:
        return cls(
            id=str(item.get("id", "")),
            name=str(item.get("name", "")),
            version=item.get("version") if isinstance(item.get("version"), str) else None,
            category=str(item.get("category", "")),
            confidence=float(item.get("confidence", 0.0)),
            cpe_pairs=[
                (str(c.get("vendor")), str(c.get("product")))
                for c in item.get("cpe_candidates", [])
                if isinstance(c, dict)
            ],
            evidence=[e for e in item.get("evidence", []) if isinstance(e, dict)],
            notes=[str(n) for n in item.get("notes", [])],
        )


@dataclass(slots=True)
class ExposureView:
    indexed: bool
    products: list[dict[str, Any]]
    ports: list[int]
    hints: list[str]
    provider: str | None
    mode: str


@dataclass(slots=True)
class NvdResult:
    observed: ObservedProduct
    lookup_status: str
    total_matches: int
    truncated: bool
    matches: list[dict[str, Any]]  # full records from the tool output


@dataclass(slots=True)
class RunState:
    telemetry: dict[str, Any]
    target: str | None = None
    technologies: list[Tech] = field(default_factory=list)
    exposure: ExposureView | None = None
    crt: dict[str, Any] | None = None
    nvd_results: list[NvdResult] = field(default_factory=list)
    calls_done: list[dict[str, Any]] = field(default_factory=list)
    fingerprint_done: bool = False
    exposure_attempted: bool = False

    # ------------------------------------------------------------------ observed products

    def observed_products(self) -> list[ObservedProduct]:
        out: list[ObservedProduct] = []
        for tech in self.technologies:
            if not tech.cpe_pairs:
                continue
            if tech.version is not None:
                out.extend(
                    ObservedProduct(tech.id, tech.name, v, p, tech.version, "fingerprint")
                    for v, p in tech.cpe_pairs
                )
                continue
            version = self._exposure_version(tech)
            if version is not None:
                out.extend(
                    ObservedProduct(tech.id, tech.name, v, p, version, "exposure")
                    for v, p in tech.cpe_pairs
                )
        return out

    def _exposure_version(self, tech: Tech) -> str | None:
        """A version third-party data reports for the same product (vendor names differ in the
        wild, so only the product token is compared)."""
        if self.exposure is None or not self.exposure.indexed:
            return None
        products = {p for _, p in tech.cpe_pairs}
        versions = {
            str(ep["version"])
            for ep in self.exposure.products
            if ep.get("product") in products
            and isinstance(ep.get("version"), str)
            and parse_version(ep["version"]) is not None
        }
        return next(iter(versions)) if len(versions) == 1 else None

    # ------------------------------------------------------------------ hypotheses

    def hypotheses(self) -> list[Tech]:
        return [t for t in self.technologies if t.cpe_pairs]

    def is_resolved(self, tech: Tech) -> bool:
        pairs = {
            (o.vendor, o.product, o.version)
            for o in self.observed_products()
            if o.technology_id == tech.id
        }
        if pairs:
            # "Checked" means asked: a lookup that failed is not retried forever.
            queried = {
                (
                    c["arguments"].get("vendor"),
                    c["arguments"].get("product"),
                    c["arguments"].get("version"),
                )
                for c in self.calls_done
                if c["tool"] == "nvd_cve_search"
            }
            return pairs <= queried
        # No version anywhere: only exposure data could still supply one.
        return self.exposure_attempted or not self.telemetry.get("remote_ip")

    def open_hypotheses(self) -> list[Tech]:
        return [t for t in self.hypotheses() if not self.is_resolved(t)]

    # ------------------------------------------------------------------ indicators

    def indicators_for(self, tech: Tech, *, range_match: bool) -> Indicators:
        exposure_version = self._exposure_version(tech) if tech.version is None else None
        return Indicators(
            product_identified=True,
            version_observed=tech.version is not None or exposure_version is not None,
            cpe_range_match=range_match,
            exposure_confirmed=self._exposure_confirms(tech),
            second_source=self._second_source(tech),
        )

    def _exposure_confirms(self, tech: Tech) -> bool:
        if self.exposure is None or not self.exposure.indexed:
            return False
        products = {p for _, p in tech.cpe_pairs}
        for ep in self.exposure.products:
            if ep.get("product") not in products:
                continue
            reported = ep.get("version")
            if tech.version is None or reported is None or reported == tech.version:
                return True
        return False

    @staticmethod
    def _second_source(tech: Tech) -> bool:
        if tech.version is None:
            return False
        kinds = {e.get("source") for e in tech.evidence if e.get("version") == tech.version}
        return len(kinds) >= 2

    def technology(self, tech_id: str) -> Tech | None:
        return next((t for t in self.technologies if t.id == tech_id), None)

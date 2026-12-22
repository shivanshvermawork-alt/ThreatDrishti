"""SYNTHETIC NVD API 2.0 payloads for plumbing tests (ingest, snapshot, client, CLI).

Every CVE id here is in the unmistakable ``CVE-2099-*`` range and every product is invented or
generic. These are NOT NVD data and must never be used to assert real-world vulnerability facts -
those belong in tests/golden/, which run against data actually loaded from NVD.
"""

from __future__ import annotations

from typing import Any


def cpe(vendor: str, product: str, version: str = "*", part: str = "a") -> str:
    return f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def cpe_match(criteria: str, *, vulnerable: bool = True, **bounds: str) -> dict[str, Any]:
    """``bounds`` uses NVD's camelCase keys, e.g. ``versionEndExcluding="2.0"``."""
    return {
        "vulnerable": vulnerable,
        "criteria": criteria,
        "matchCriteriaId": "00000000-0000-0000-0000-000000000000",
        **bounds,
    }


def vulnerability(
    cve_id: str,
    *,
    nodes: list[dict[str, Any]] | None = None,
    operator: str | None = None,
    metrics: dict[str, Any] | None = None,
    description: str = "Synthetic test record.",
    status: str = "Analyzed",
    configurations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if configurations is None:
        configurations = []
        if nodes is not None:
            config: dict[str, Any] = {"nodes": nodes}
            if operator:
                config["operator"] = operator
            configurations.append(config)
    cve: dict[str, Any] = {
        "id": cve_id,
        "published": "2099-01-02T03:04:05.678",
        "lastModified": "2099-02-03T04:05:06.789",
        "vulnStatus": status,
        "descriptions": [
            {"lang": "es", "value": "Registro sintetico."},
            {"lang": "en", "value": description},
        ],
        "references": [
            {"url": "https://example.invalid/advisory", "source": "test", "tags": ["x"]}
        ],
        "configurations": configurations,
    }
    if metrics is not None:
        cve["metrics"] = metrics
    return {"cve": cve}


def cvss(version: str, score: float, severity: str, *, primary: bool = True) -> dict[str, Any]:
    return {
        "source": "nvd@nist.gov" if primary else "other@example.invalid",
        "type": "Primary" if primary else "Secondary",
        "cvssData": {
            "version": version,
            "vectorString": f"CVSS:{version}/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "baseScore": score,
            "baseSeverity": severity,
        },
    }


def page(
    vulns: list[dict[str, Any]], *, start: int = 0, total: int | None = None
) -> dict[str, Any]:
    return {
        "resultsPerPage": len(vulns),
        "startIndex": start,
        "totalResults": total if total is not None else start + len(vulns),
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2099-03-04T05:06:07.890",
        "vulnerabilities": vulns,
    }


def sample_page() -> dict[str, Any]:
    """A small page exercising ranges, exact versions, an AND configuration, and odd records."""
    return page(
        [
            vulnerability(
                "CVE-2099-0001",
                nodes=[
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            cpe_match(
                                cpe("acme", "widget_server"),
                                versionStartIncluding="2.4.49",
                                versionEndIncluding="2.4.50",
                            ),
                            cpe_match(cpe("acme", "widget_server", "1.0")),
                        ],
                    }
                ],
                metrics={
                    "cvssMetricV30": [cvss("3.0", 5.0, "MEDIUM")],
                    "cvssMetricV31": [
                        cvss("3.1", 2.0, "LOW", primary=False),
                        cvss("3.1", 7.5, "HIGH"),
                    ],
                },
            ),
            vulnerability(
                "CVE-2099-0002",
                operator="AND",
                nodes=[
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [cpe_match(cpe("acme", "widget_app", "1.0"))],
                    },
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            cpe_match(cpe("acme", "widget_os", "9", part="o"), vulnerable=False)
                        ],
                    },
                ],
                metrics={"cvssMetricV30": [cvss("3.0", 9.8, "CRITICAL")]},
            ),
            # Awaiting analysis: no configurations, no metrics.
            vulnerability("CVE-2099-0003", status="Awaiting Analysis"),
            # One parseable and one garbage criteria string.
            vulnerability(
                "CVE-2099-0004",
                nodes=[
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            cpe_match(cpe("acme", "widget_server", "3.0")),
                            cpe_match("not-a-cpe"),
                        ],
                    }
                ],
            ),
        ]
    )

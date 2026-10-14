"""Turn NVD CVE API 2.0 JSON into rows of the local mirror. Pure parsing plus one DB transaction."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Engine, delete, insert, select
from sqlalchemy.orm import Session

from app.grounding.cpe_matcher import parse_cpe23
from app.grounding.explain_index import index_descriptions
from app.models import CpeMatch, Cve, NvdSyncState

_CHUNK = 500
_CVSS_KEYS = ("cvssMetricV31", "cvssMetricV30")  # v3.x only; v2 and v4 are deliberately ignored


@dataclass(frozen=True, slots=True)
class IngestResult:
    cve_count: int
    match_count: int
    skipped_matches: int  # cpeMatch entries whose criteria could not be parsed
    removed_stale: int  # CVEs whose rows for this product were dropped (NVD no longer returns them)


def parse_nvd_datetime(value: object) -> datetime | None:
    """NVD timestamps are UTC without an offset (``2021-12-10T10:15:09.143``)."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def english_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions")
    if not isinstance(descriptions, list):
        return ""
    entries = [d for d in descriptions if isinstance(d, dict) and isinstance(d.get("value"), str)]
    for entry in entries:
        if entry.get("lang") == "en":
            return str(entry["value"])
    return str(entries[0]["value"]) if entries else ""


def extract_cvss_v3(cve: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    """(score, severity, vector). Prefers v3.1 over v3.0 and NVD's Primary over Secondary."""
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return None, None, None
    for key in _CVSS_KEYS:
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        valid = [e for e in entries if isinstance(e, dict) and isinstance(e.get("cvssData"), dict)]
        valid.sort(key=lambda e: e.get("type") != "Primary")  # stable: Primary first
        for entry in valid:
            data = entry["cvssData"]
            score = data.get("baseScore")
            if isinstance(score, int | float) and not isinstance(score, bool):
                severity = data.get("baseSeverity") or entry.get("baseSeverity")
                vector = data.get("vectorString")
                return (
                    float(score),
                    severity.upper() if isinstance(severity, str) else None,
                    vector if isinstance(vector, str) else None,
                )
    return None, None, None


def _references(cve: dict[str, Any]) -> list[dict[str, Any]]:
    refs = cve.get("references")
    if not isinstance(refs, list):
        return []
    out: list[dict[str, Any]] = []
    for ref in refs:
        if isinstance(ref, dict) and isinstance(ref.get("url"), str):
            tags = ref.get("tags")
            out.append(
                {
                    "url": ref["url"],
                    "source": ref.get("source") if isinstance(ref.get("source"), str) else None,
                    "tags": [t for t in tags if isinstance(t, str)]
                    if isinstance(tags, list)
                    else [],
                }
            )
    return out


def _opt_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def extract_match_rows(cve: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """Flatten ``configurations -> nodes -> cpeMatch`` keeping the tree position and operators."""
    rows: list[dict[str, Any]] = []
    skipped = 0
    configurations = cve.get("configurations")
    if not isinstance(configurations, list):
        return rows, skipped
    for config_index, config in enumerate(configurations):
        if not isinstance(config, dict):
            continue
        config_operator = _opt_str(config.get("operator"))
        nodes = config.get("nodes")
        for node_index, node in enumerate(nodes if isinstance(nodes, list) else []):
            if not isinstance(node, dict):
                continue
            node_operator = _opt_str(node.get("operator")) or "OR"
            negate = node.get("negate") is True
            matches = node.get("cpeMatch")
            for match in matches if isinstance(matches, list) else []:
                criteria = match.get("criteria") if isinstance(match, dict) else None
                cpe = parse_cpe23(criteria)
                if cpe is None or not isinstance(match, dict):
                    skipped += 1
                    continue
                rows.append(
                    {
                        "cve_id": cve["id"],
                        "config_index": config_index,
                        "node_index": node_index,
                        "config_operator": config_operator,
                        "node_operator": node_operator,
                        "node_negate": negate,
                        "match_criteria_id": _opt_str(match.get("matchCriteriaId")),
                        "criteria": criteria,
                        "vendor": cpe.vendor.lower(),
                        "product": cpe.product.lower(),
                        "version": cpe.version,
                        "version_start_including": _opt_str(match.get("versionStartIncluding")),
                        "version_start_excluding": _opt_str(match.get("versionStartExcluding")),
                        "version_end_including": _opt_str(match.get("versionEndIncluding")),
                        "version_end_excluding": _opt_str(match.get("versionEndExcluding")),
                        "vulnerable": match.get("vulnerable") is True,
                    }
                )
    return rows, skipped


def iter_vulnerabilities(pages: Iterable[dict[str, Any]]) -> Iterable[dict[str, Any]]:
    """Yield the ``cve`` object of each ``vulnerabilities[]`` entry that has a valid id."""
    for page in pages:
        vulns = page.get("vulnerabilities") if isinstance(page, dict) else None
        for item in vulns if isinstance(vulns, list) else []:
            cve = item.get("cve") if isinstance(item, dict) else None
            if isinstance(cve, dict) and isinstance(cve.get("id"), str) and cve["id"]:
                yield cve


def _chunks(items: list[str]) -> Iterable[list[str]]:
    for i in range(0, len(items), _CHUNK):
        yield items[i : i + _CHUNK]


def ingest_pages(
    engine: Engine,
    pages: Iterable[dict[str, Any]],
    *,
    vendor: str,
    product: str,
    source: str,
    synced_at: datetime | None = None,
) -> IngestResult:
    """Replace the mirror's rows for the CVEs in ``pages`` in a single transaction.

    Re-running is idempotent. Because ``pages`` is the complete answer for vendor:product, rows of
    this product for CVEs that are no longer returned (rejected, re-analysed away) are removed.
    """
    synced_at = synced_at or datetime.now(UTC)
    ingested_at = datetime.now(UTC)
    cve_rows: dict[str, Cve] = {}
    rows_by_cve: dict[str, list[dict[str, Any]]] = {}
    skipped = 0
    for cve in iter_vulnerabilities(pages):
        score, severity, vector = extract_cvss_v3(cve)
        cve_rows[cve["id"]] = Cve(
            id=cve["id"],
            description=english_description(cve),
            published=parse_nvd_datetime(cve.get("published")),
            last_modified=parse_nvd_datetime(cve.get("lastModified")),
            vuln_status=_opt_str(cve.get("vulnStatus")),
            cvss_v3_score=score,
            cvss_v3_severity=severity,
            cvss_v3_vector=vector,
            references_json=_references(cve),
            ingested_at=ingested_at,
        )
        # A CVE can appear on two pages if NVD's data shifts mid-sync; the last copy wins.
        rows_by_cve[cve["id"]], bad = extract_match_rows(cve)
        skipped += bad
    match_rows = [row for rows in rows_by_cve.values() for row in rows]

    ids = list(cve_rows)
    with Session(engine) as session:
        for row in cve_rows.values():
            session.merge(row)
        session.flush()
        index_descriptions(session.connection(), [(r.id, r.description) for r in cve_rows.values()])
        for chunk in _chunks(ids):
            session.execute(delete(CpeMatch).where(CpeMatch.cve_id.in_(chunk)))  # type: ignore[attr-defined]
        for start in range(0, len(match_rows), 2000):
            session.execute(insert(CpeMatch), match_rows[start : start + 2000])

        existing = set(
            session.execute(
                select(CpeMatch.cve_id)
                .where(CpeMatch.vendor == vendor, CpeMatch.product == product)  # type: ignore[arg-type]
                .distinct()
            ).scalars()
        )
        stale = sorted(existing - set(ids))
        for chunk in _chunks(stale):
            session.execute(
                delete(CpeMatch).where(
                    CpeMatch.vendor == vendor,  # type: ignore[arg-type]
                    CpeMatch.product == product,  # type: ignore[arg-type]
                    CpeMatch.cve_id.in_(chunk),  # type: ignore[attr-defined]
                )
            )

        product_matches = sum(
            1 for r in match_rows if r["vendor"] == vendor and r["product"] == product
        )
        session.merge(
            NvdSyncState(
                vendor=vendor,
                product=product,
                synced_at=synced_at,
                source=source,
                cve_count=len(ids),
                match_count=product_matches,
            )
        )
        session.commit()
    return IngestResult(
        cve_count=len(ids),
        match_count=len(match_rows),
        skipped_matches=skipped,
        removed_stale=len(stale),
    )

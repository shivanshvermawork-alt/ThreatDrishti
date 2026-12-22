"""Loading CISA KEV and FIRST EPSS into the local database, from the network or from a snapshot.

Parsing is strict about what it keeps (valid CVE ids, scores between 0 and 1) and silent about
the rest: unknown fields are ignored, a bad row is skipped and counted, never guessed at. KEV is
replaced as a whole (an entry removed from the catalog disappears); EPSS rows are replaced for the
ids that were asked for. The catalog's own date and the EPSS score date are kept, so every card
can say "as of <date>".
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from app.clients.epss_client import EpssClient
from app.clients.kev_client import KevClient
from app.config import REPO_ROOT
from app.models import Cve, Epss, Kev, RiskSyncState

DEFAULT_RISK_DIR = REPO_ROOT / "data" / "risk_snapshot"
KEV_FILE = "kev.json"
EPSS_FILE = "epss.json"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,19}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")


@dataclass(slots=True)
class LoadResult:
    source: str
    rows: int
    skipped: int
    as_of: str | None
    origin: str


def _date(value: Any) -> str | None:
    text = str(value or "")
    return text[:10] if _DATE.match(text) else None


def parse_kev(catalog: dict[str, Any]) -> tuple[list[dict[str, Any]], int, str | None]:
    """(entries, skipped, catalog date)."""
    rows: list[dict[str, Any]] = []
    skipped = 0
    for item in catalog.get("vulnerabilities", []):
        cve_id = str(item.get("cveID", "")).strip().upper() if isinstance(item, dict) else ""
        if not _CVE.match(cve_id):
            skipped += 1
            continue
        ransomware = str(item.get("knownRansomwareCampaignUse", "Unknown"))
        rows.append(
            {
                "cve_id": cve_id,
                "vendor": str(item.get("vendorProject", ""))[:200],
                "product": str(item.get("product", ""))[:200],
                "name": str(item.get("vulnerabilityName", ""))[:500],
                "date_added": _date(item.get("dateAdded")),
                "due_date": _date(item.get("dueDate")),
                "known_ransomware_use": ransomware
                if ransomware in ("Known", "Unknown")
                else "Unknown",
                "notes": str(item.get("notes", ""))[:2000],
            }
        )
    return rows, skipped, _date(catalog.get("dateReleased"))


def parse_epss(raw: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    rows: list[dict[str, Any]] = []
    skipped = 0
    for item in raw:
        try:
            cve_id = str(item["cve"]).strip().upper()
            score, percentile = float(item["epss"]), float(item["percentile"])
        except (KeyError, TypeError, ValueError):
            skipped += 1
            continue
        if not _CVE.match(cve_id) or not (0 <= score <= 1) or not (0 <= percentile <= 1):
            skipped += 1
            continue
        rows.append(
            {
                "cve_id": cve_id,
                "score": score,
                "percentile": percentile,
                "score_date": _date(item.get("date")) or "",
            }
        )
    return rows, skipped


def _state(session: Session, source: str, as_of: str | None, count: int, origin: str) -> None:
    session.merge(
        RiskSyncState(
            source=source, synced_at=datetime.now(UTC), as_of=as_of, row_count=count, origin=origin
        )
    )


def load_kev(engine: Engine, catalog: dict[str, Any], origin: str = "api") -> LoadResult:
    rows, skipped, as_of = parse_kev(catalog)
    with Session(engine) as session:
        session.execute(delete(Kev))
        session.add_all(Kev(**row) for row in rows)
        _state(session, "kev", as_of, len(rows), origin)
        session.commit()
    return LoadResult("kev", len(rows), skipped, as_of, origin)


def load_epss(
    engine: Engine, raw: list[dict[str, Any]], asked: Iterable[str], origin: str = "api"
) -> LoadResult:
    rows, skipped = parse_epss(raw)
    asked_ids = {a.upper() for a in asked}
    with Session(engine) as session:
        if asked_ids:
            session.execute(delete(Epss).where(Epss.cve_id.in_(sorted(asked_ids))))  # type: ignore[attr-defined]
        session.add_all(Epss(**row) for row in rows)
        as_of = max((r["score_date"] for r in rows if r["score_date"]), default=None)
        _state(session, "epss", as_of, len(rows), origin)
        session.commit()
    return LoadResult("epss", len(rows), skipped, as_of, origin)


def local_cve_ids(engine: Engine) -> list[str]:
    with Session(engine) as session:
        return sorted(session.execute(select(Cve.id)).scalars())


# --------------------------------------------------------------------------- snapshots


def write_json(directory: Path, name: str, payload: Any) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    temp = path.with_suffix(".json.tmp")
    temp.write_text(json.dumps(payload), encoding="utf-8")
    temp.replace(path)
    return path


def read_json(directory: Path, name: str) -> Any | None:
    path = directory / name
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_risk_snapshots(engine: Engine, directory: Path = DEFAULT_RISK_DIR) -> list[LoadResult]:
    """Offline: load kev.json / epss.json from ``directory``. No network."""
    results: list[LoadResult] = []
    catalog = read_json(directory, KEV_FILE)
    if isinstance(catalog, dict):
        results.append(load_kev(engine, catalog, "snapshot"))
    epss = read_json(directory, EPSS_FILE)
    if isinstance(epss, dict) and isinstance(epss.get("rows"), list):
        results.append(load_epss(engine, epss["rows"], epss.get("asked", []), "snapshot"))
    return results


# --------------------------------------------------------------------------- network sync


def sync_risk(
    engine: Engine,
    kev_client: KevClient,
    epss_client: EpssClient,
    *,
    snapshot_dir: Path | None = None,
) -> list[LoadResult]:
    """Download KEV and the EPSS scores of every local CVE; optionally save snapshots."""
    results: list[LoadResult] = []
    catalog = kev_client.fetch_catalog()
    if snapshot_dir is not None:
        write_json(snapshot_dir, KEV_FILE, catalog)
    results.append(load_kev(engine, catalog))
    ids = local_cve_ids(engine)
    raw = epss_client.fetch(ids)
    if snapshot_dir is not None:
        write_json(
            snapshot_dir,
            EPSS_FILE,
            {"fetched_at": datetime.now(UTC).isoformat(), "asked": ids, "rows": raw},
        )
    results.append(load_epss(engine, raw, ids))
    return results

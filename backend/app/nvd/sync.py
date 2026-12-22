"""Sync orchestration: fetch products from NVD (or read snapshots) and ingest them.

The network client is injected (anything with ``fetch_product_pages``), so this module has no HTTP
dependency and tests run with fakes.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError

from app.clients.nvd_client import NvdClientError
from app.nvd.ingest import ingest_pages
from app.nvd.snapshot import SnapshotError, list_snapshot_files, read_snapshot, write_snapshot

Log = Callable[[str], None]


class PageSource(Protocol):
    def fetch_product_pages(self, vendor: str, product: str) -> Iterator[dict[str, Any]]: ...


@dataclass(frozen=True, slots=True)
class ProductResult:
    vendor: str
    product: str
    ok: bool
    cve_count: int = 0
    match_count: int = 0
    skipped_matches: int = 0
    removed_stale: int = 0
    note: str | None = None  # warning when ok, reason when not ok


def _describe(result: ProductResult) -> str:
    label = f"{result.vendor}:{result.product}"
    if not result.ok:
        return f"  FAILED  {label}: {result.note}"
    extra = f" ({result.note})" if result.note else ""
    return (
        f"  ok      {label}: {result.cve_count} CVEs, {result.match_count} cpe rows, "
        f"{result.removed_stale} stale removed{extra}"
    )


def _empty_warning(cve_count: int) -> str | None:
    return (
        "no CVEs found - check the vendor/product tokens against NVD's CPE names"
        if cve_count == 0
        else None
    )


def sync_products(
    engine: Engine,
    client: PageSource,
    products: Iterable[tuple[str, str]],
    *,
    snapshot_dir: Path | None = None,
    log: Log = print,
) -> list[ProductResult]:
    """Fetch and ingest each product. A failure in one product never aborts the others.

    Each product is ingested atomically after all of its pages arrived, so an interrupted fetch
    leaves the previous data for that product untouched.
    """
    results: list[ProductResult] = []
    for vendor, product in products:
        log(f"syncing {vendor}:{product} ...")
        fetched_at = datetime.now(UTC)
        try:
            pages = list(client.fetch_product_pages(vendor, product))
            if snapshot_dir is not None:
                path = write_snapshot(snapshot_dir, vendor, product, pages, fetched_at)
                log(f"  snapshot saved: {path}")
            ingested = ingest_pages(
                engine,
                pages,
                vendor=vendor,
                product=product,
                source="api",
                synced_at=fetched_at,
            )
        except (NvdClientError, SnapshotError, OSError, SQLAlchemyError) as exc:
            result = ProductResult(vendor, product, ok=False, note=str(exc))
        else:
            result = ProductResult(
                vendor,
                product,
                ok=True,
                cve_count=ingested.cve_count,
                match_count=ingested.match_count,
                skipped_matches=ingested.skipped_matches,
                removed_stale=ingested.removed_stale,
                note=_empty_warning(ingested.cve_count),
            )
        log(_describe(result))
        results.append(result)
    return results


def load_snapshots(engine: Engine, snapshot_dir: Path, *, log: Log = print) -> list[ProductResult]:
    """Load every ``<vendor>__<product>.json`` in ``snapshot_dir``. Offline; no network."""
    files = list_snapshot_files(snapshot_dir)
    if not files:
        log(f"no snapshot files in {snapshot_dir}")
    results: list[ProductResult] = []
    for path in files:
        try:
            snap = read_snapshot(path)
            ingested = ingest_pages(
                engine,
                snap.pages,
                vendor=snap.vendor,
                product=snap.product,
                source="snapshot",
                synced_at=snap.fetched_at,
            )
        except (SnapshotError, OSError, SQLAlchemyError) as exc:
            vendor, _, product = path.stem.partition("__")
            result = ProductResult(vendor, product, ok=False, note=str(exc))
        else:
            result = ProductResult(
                snap.vendor,
                snap.product,
                ok=True,
                cve_count=ingested.cve_count,
                match_count=ingested.match_count,
                skipped_matches=ingested.skipped_matches,
                removed_stale=ingested.removed_stale,
                note=_empty_warning(ingested.cve_count),
            )
        log(_describe(result))
        results.append(result)
    return results

"""Command line for the local NVD mirror.

    python -m app.nvd sync [--products apache:http_server nginx:nginx ...] [--save-snapshot]
    python -m app.nvd load-snapshot [--snapshot-dir DIR]
    python -m app.nvd status
    python -m app.nvd lookup <vendor> <product> <version>

Run from ``backend/`` (or with ``backend`` on PYTHONPATH). The NVD API key is read from the
``NVD_API_KEY`` setting (environment or .env) by ``app.config``; it is never a command line
argument and never printed.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app.clients.epss_client import EpssClient, EpssError
from app.clients.kev_client import KevClient, KevError
from app.clients.nvd_client import NvdClient
from app.config import Settings, get_settings
from app.db import create_db_engine, init_db
from app.grounding.nvd_lookup import lookup_cves
from app.models import CpeMatch, Cve, NvdSyncState
from app.nvd.products import DEFAULT_PRODUCTS, parse_product_token
from app.nvd.snapshot import DEFAULT_SNAPSHOT_DIR
from app.nvd.sync import ProductResult, load_snapshots, sync_products
from app.risk.store import DEFAULT_RISK_DIR, load_risk_snapshots, sync_risk


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.nvd",
        description="Maintain and query the local NVD mirror used by the CVE matcher.",
    )
    parser.add_argument(
        "--db", metavar="URL", help="database URL (default: DATABASE_URL from settings)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sync = sub.add_parser("sync", help="download CVEs for selected products from NVD API 2.0")
    sync.add_argument(
        "--products",
        nargs="+",
        metavar="VENDOR:PRODUCT",
        help="products to sync (default: the benchmark targets plus extras; see --list-defaults)",
    )
    sync.add_argument(
        "--list-defaults", action="store_true", help="print the default products and exit"
    )
    sync.add_argument(
        "--save-snapshot",
        action="store_true",
        help="also save the raw NVD responses to the snapshot directory for offline use",
    )
    sync.add_argument("--snapshot-dir", type=Path, default=DEFAULT_SNAPSHOT_DIR)

    load = sub.add_parser("load-snapshot", help="load saved NVD JSON from disk (no network)")
    load.add_argument("--snapshot-dir", type=Path, default=DEFAULT_SNAPSHOT_DIR)

    risk = sub.add_parser(
        "sync-risk",
        help="download CISA KEV and FIRST EPSS (scores for the CVEs in the local table)",
    )
    risk.add_argument(
        "--save-snapshot", action="store_true", help="also save the raw data for offline use"
    )
    risk.add_argument("--snapshot-dir", type=Path, default=DEFAULT_RISK_DIR)

    load_risk = sub.add_parser(
        "load-risk-snapshot", help="load saved KEV/EPSS data from disk (no network)"
    )
    load_risk.add_argument("--snapshot-dir", type=Path, default=DEFAULT_RISK_DIR)

    sub.add_parser("status", help="show what the local mirror contains")

    lookup = sub.add_parser("lookup", help="CVEs that the rule-based matcher finds for a version")
    lookup.add_argument("vendor")
    lookup.add_argument("product")
    lookup.add_argument("version")
    lookup.add_argument("--max-results", type=int, default=25)
    lookup.add_argument("--json", action="store_true", help="machine-readable output")
    return parser


def _open_engine(db_url: str | None, settings: Settings) -> Engine:
    engine = create_db_engine(db_url or settings.database_url)
    init_db(engine)
    return engine


def _print_defaults() -> int:
    for vendor, product, why in DEFAULT_PRODUCTS:
        print(f"{vendor + ':' + product:<24} {why}")
    return 0


def _cmd_sync(args: argparse.Namespace, settings: Settings, engine: Engine) -> int:
    try:
        products = (
            [parse_product_token(token) for token in args.products]
            if args.products
            else [(v, p) for v, p, _ in DEFAULT_PRODUCTS]
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    api_key = settings.nvd_api_key.get_secret_value() or None
    if api_key:
        print("NVD_API_KEY found: using the higher rate limit (about 1 request/second).")
    else:
        print(
            "NVD_API_KEY not set: using the public rate limit (one request every 6.5 s). "
            "Set NVD_API_KEY in .env for faster syncs."
        )
    print(f"{len(products)} product(s); a product can take several requests.")
    with NvdClient(api_key) as client:
        results = sync_products(
            engine,
            client,
            products,
            snapshot_dir=args.snapshot_dir if args.save_snapshot else None,
        )
    return _summarize(results)


def _cmd_load_snapshot(args: argparse.Namespace, engine: Engine) -> int:
    return _summarize(load_snapshots(engine, args.snapshot_dir))


def _summarize(results: list[ProductResult]) -> int:
    failed = [r for r in results if not r.ok]
    empty = [r for r in results if r.ok and r.cve_count == 0]
    print(
        f"done: {len(results) - len(failed)} ok, {len(failed)} failed, "
        f"{len(empty)} returned no CVEs"
    )
    return 1 if failed or not results else 0


def _cmd_status(engine: Engine) -> int:
    with Session(engine) as session:
        states = (
            session.execute(
                select(NvdSyncState).order_by(NvdSyncState.vendor, NvdSyncState.product)
            )
            .scalars()
            .all()
        )
        total_cves = session.execute(select(func.count()).select_from(Cve)).scalar_one()
        total_rows = session.execute(select(func.count()).select_from(CpeMatch)).scalar_one()
    print(f"CVEs in database: {total_cves}   cpe_match rows: {total_rows}")
    if not states:
        print("nothing synced yet: run `python -m app.nvd sync` or `load-snapshot`")
        return 0
    print(f"{'vendor:product':<28}{'CVEs':>6}{'rows':>7}  {'source':<9}synced_at (UTC)")
    for state in states:
        label = f"{state.vendor}:{state.product}"
        stamp = state.synced_at.strftime("%Y-%m-%d %H:%M:%S")
        print(f"{label:<28}{state.cve_count:>6}{state.match_count:>7}  {state.source:<9}{stamp}")
    return 0


def _cmd_lookup(args: argparse.Namespace, engine: Engine) -> int:
    result = lookup_cves(
        engine, args.vendor, args.product, args.version, max_results=args.max_results
    )
    if args.json:
        payload = {
            "status": result.status,
            "total_matches": result.total_matches,
            "nvd_data_as_of": result.nvd_data_as_of.isoformat() if result.nvd_data_as_of else None,
            "matches": [
                {
                    "cve_id": hit.cve.id,
                    "cvss_v3_score": hit.cve.cvss_v3_score,
                    "severity": hit.cve.cvss_v3_severity,
                    "matched": [fired.describe() for fired in hit.verdict.fired],
                    "unverified_conditions": list(hit.verdict.conditions),
                }
                for hit in result.hits
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0
    label = f"{args.vendor}:{args.product} {args.version}"
    if result.status == "needs_version":
        print(f"{label}: no concrete version - nothing is matched without one (needs_version)")
        return 0
    if result.status == "no_data":
        print(f"{label}: product is not in the local database (run `sync` for it)")
        return 1
    as_of = result.nvd_data_as_of.strftime("%Y-%m-%d %H:%M UTC") if result.nvd_data_as_of else "?"
    print(
        f"{label}: {result.total_matches} CVE(s) match by CPE version range "
        f"(NVD data as of {as_of}; {result.candidate_count} candidates checked)"
    )
    for hit in result.hits:
        score = hit.cve.cvss_v3_score
        severity = hit.cve.cvss_v3_severity or "-"
        score_text = f"{score:>4}" if score is not None else "   -"
        print(f"  {hit.cve.id:<16} {score_text} {severity:<9} {hit.verdict.fired[0].describe()}")
        for condition in hit.verdict.conditions:
            print(f"      unverified platform condition: {condition}")
    if result.uncomparable_count:
        print(f"  ({result.uncomparable_count} candidate(s) had unorderable versions; not matched)")
    if result.total_matches > len(result.hits):
        print(f"  ... {result.total_matches - len(result.hits)} more; raise --max-results")
    return 0


def _print_risk(results: list) -> int:  # type: ignore[type-arg]
    if not results:
        print("nothing loaded: no snapshot files found (run sync-risk first)")
        return 1
    for r in results:
        print(
            f"{r.source}: {r.rows} rows ({r.skipped} skipped), as of {r.as_of or 'unknown'}, "
            f"from {r.origin}"
        )
    return 0


def _cmd_sync_risk(args: argparse.Namespace, engine: Engine) -> int:
    kev, epss = KevClient(), EpssClient()
    try:
        results = sync_risk(
            engine, kev, epss, snapshot_dir=args.snapshot_dir if args.save_snapshot else None
        )
    except (KevError, EpssError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        print("Nothing was changed. Offline alternative: load-risk-snapshot.", file=sys.stderr)
        return 1
    finally:
        kev.close()
        epss.close()
    return _print_risk(results)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = get_settings()
    except ValueError as exc:
        print(f"error: invalid configuration: {exc}", file=sys.stderr)
        return 2
    if args.command == "sync" and args.list_defaults:
        return _print_defaults()  # needs no database
    engine = _open_engine(args.db, settings)
    try:
        if args.command == "sync":
            return _cmd_sync(args, settings, engine)
        if args.command == "load-snapshot":
            return _cmd_load_snapshot(args, engine)
        if args.command == "sync-risk":
            return _cmd_sync_risk(args, engine)
        if args.command == "load-risk-snapshot":
            return _print_risk(load_risk_snapshots(engine, args.snapshot_dir))
        if args.command == "status":
            return _cmd_status(engine)
        return _cmd_lookup(args, engine)
    finally:
        engine.dispose()

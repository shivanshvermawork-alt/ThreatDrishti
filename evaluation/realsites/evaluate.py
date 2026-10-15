"""Run the pipeline on real sites and score it against what is truly deployed there.

Telemetry comes from one of two places:

* ``collector``: the evaluation collector's single GET of each listed site (``collector.py``);
* ``export``: telemetry the extension captured in the user's own browser, exported from the local
  database with ``python -m app.export_telemetry`` (already redacted).

Nothing is scored for a site without telemetry (robots.txt, network error, nothing exported): it is
listed with the reason and left out of every number.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmark import neutral, oracle, runner

from . import scoring
from .collector import (
    Collected,
    Collector,
    CollectorError,
    RobotsDisallowed,
    Transport,
    http_transport,
)
from .config import Site, SitesFile, known_products

RESULTS_ROOT = runner.RESULTS_DIR / "real-sites"
SCHEMA = 1
EXPORT_DIR = runner.REPO_ROOT / "evaluation" / "real-telemetry"


def scope_for(site: Site) -> dict[str, Any]:
    """Only this site's host is in scope for the agent (an IP address becomes a /32 range)."""
    try:
        ipaddress.ip_address(site.host)
    except ValueError:
        return {"allowed_domains": [site.host], "allowed_cidrs": []}
    return {
        "allowed_domains": [],
        "allowed_cidrs": [f"{site.host}/{32 if '.' in site.host else 128}"],
    }


def products_cpe() -> dict[str, list[list[str]]]:
    data = json.loads(
        (runner.REPO_ROOT / "backend" / "app" / "tools" / "data" / "tech_rules.json").read_text(
            encoding="utf-8"
        )
    )
    items = data if isinstance(data, list) else data.get("technologies", list(data.values()))
    return {r["id"]: r.get("cpe", []) for r in items if isinstance(r, dict) and "id" in r}


def expected_for(site: Site, snapshot_dir: Path) -> dict[str, scoring.Expected]:
    """The oracle's CVE set for the TRUE version of each component (raw NVD snapshot, no matcher)."""
    cpes = products_cpe()
    result: dict[str, scoring.Expected] = {}
    for component in site.true_components:
        if component.version is None:
            result[component.product] = scoring.Expected(
                None, "the true version is hidden or unknown"
            )
            continue
        pairs = cpes.get(component.product, [])
        if not pairs:
            result[component.product] = scoring.Expected(
                None, "this product has no CPE mapping, so no CVE can be matched for it"
            )
            continue
        affected: set[str] = set()
        skipped: set[str] = set()
        try:
            for vendor, product in pairs:
                found = oracle.affected_cves(snapshot_dir, vendor, product, component.version)
                affected |= found.affected
                skipped |= found.unhandled
        except oracle.OracleError as exc:
            result[component.product] = scoring.Expected(None, f"oracle unavailable: {exc}")
            continue
        note = (
            f"{len(skipped - affected)} CVE(s) with non-numeric rules were not judged"
            if skipped - affected
            else ""
        )
        result[component.product] = scoring.Expected(frozenset(affected), note)
    return result


def load_exported(site: Site, directory: Path) -> dict[str, Any] | None:
    folder = site.host.replace(":", "_").strip("[]")
    file = directory / folder / "telemetry.json"
    if not file.is_file():
        return None
    document = json.loads(file.read_text(encoding="utf-8"))
    payload = document.get("payload")
    from urllib.parse import urlsplit

    if (
        not isinstance(payload, dict)
        or (urlsplit(str(payload.get("url", ""))).hostname or "").lower() != site.host
    ):
        return None
    return payload


def acquire(
    sites: SitesFile,
    source: str,
    *,
    transport: Transport = http_transport,
    export_dir: Path = EXPORT_DIR,
    pause: float = 1.0,
    log: Callable[[str], None] = print,
) -> tuple[dict[str, dict[str, Any]], dict[str, str], dict[str, list[str]]]:
    """(telemetry by site, reason a site has none, collector notes by site)."""
    telemetry: dict[str, dict[str, Any]] = {}
    missing: dict[str, str] = {}
    notes: dict[str, list[str]] = {}
    collector = (
        Collector(sites.sites, sites.contact, transport=transport, pause=pause)
        if source == "collector"
        else None
    )
    for site in sites.sites:
        if collector is not None:
            try:
                got: Collected = collector.collect(site)
            except RobotsDisallowed as exc:
                missing[site.name] = f"skipped: {exc}"
                log(f"{site.name}: {missing[site.name]}")
                continue
            except CollectorError as exc:
                missing[site.name] = f"failed: {exc}"
                log(f"{site.name}: {missing[site.name]}")
                continue
            telemetry[site.name], notes[site.name] = got.telemetry, got.notes
            log(f"{site.name}: collected with {got.requests} request(s)")
        else:
            payload = load_exported(site, export_dir)
            if payload is None:
                missing[site.name] = (
                    f"skipped: no exported telemetry for host {site.host} in {export_dir} "
                    "(browse it with the extension, then run python -m app.export_telemetry)"
                )
                log(f"{site.name}: {missing[site.name]}")
                continue
            telemetry[site.name] = payload
            notes[site.name] = ["telemetry exported from the extension's local database"]
            log(f"{site.name}: exported telemetry found")
    return telemetry, missing, notes


async def run_pipeline(
    sites: SitesFile,
    telemetry: dict[str, dict[str, Any]],
    config: runner.RunConfig,
    log: Callable[[str], None],
) -> dict[str, runner.OneRun | str]:
    engine = runner.prepare_database(
        config, runner.snapshot_fingerprint(config.snapshot_dir)["fingerprint"]
    )
    outcome: dict[str, runner.OneRun | str] = {}
    with tempfile.TemporaryDirectory() as tmp:
        config.fixtures_dir = Path(tmp)
        for index, site in enumerate(sites.sites, start=1):
            if site.name not in telemetry:
                continue
            target = f"S{index:02d}"
            neutral.write(Path(tmp), target, site.host)
            run = await runner.run_one(
                engine, config, target, telemetry[site.name], scope_for(site), 0
            )
            if run.agent["status"] == "llm_failed":
                outcome[site.name] = (
                    f"failed: {run.agent.get('error') or 'the language model was unavailable'}"
                )
            else:
                outcome[site.name] = run
            log(f"{site.name}: pipeline finished ({run.agent['status']})")
    return outcome


def evaluate(
    sites: SitesFile,
    source: str,
    *,
    config: runner.RunConfig | None = None,
    transport: Transport = http_transport,
    export_dir: Path = EXPORT_DIR,
    pause: float = 1.0,
    log: Callable[[str], None] = print,
    now: datetime | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """(results document, telemetry by site). Pure of file output; the CLI writes the files."""
    started = now or datetime.now(UTC)
    config = config or runner.RunConfig(source="real", log=log, adversarial=False, baseline=False)
    telemetry, missing, notes = acquire(
        sites, source, transport=transport, export_dir=export_dir, pause=pause, log=log
    )
    runs = asyncio.run(run_pipeline(sites, telemetry, config, log))
    names = known_products()
    scored: list[dict[str, Any]] = []
    for site in sites.sites:
        if site.name in missing:
            scored.append(scoring.not_scored(site, missing[site.name]))
            continue
        run = runs[site.name]
        if isinstance(run, str):
            scored.append(scoring.not_scored(site, run))
            continue
        entry = scoring.score_site(
            site,
            telemetry[site.name],
            run.agent["technologies"],
            run.surfaced,
            expected_for(site, config.snapshot_dir),
            names,
        )
        entry["collector_notes"] = notes.get(site.name, [])
        entry["agent"] = {
            k: run.agent[k] for k in ("status", "stop_reason", "rounds", "tool_calls")
        }
        scored.append(entry)
    provider = config.provider
    results = {
        "schema": SCHEMA,
        "label": scoring.label(len(sites.sites)),
        "stamp": runner.STAMP_MOCK
        if provider == "mock"
        else "live model run: findings are decided by the matcher and gate, not the model",
        "run": {
            "started_at": started.isoformat(timespec="seconds"),
            "provider": provider,
            "model": runner.model_for(config),
            "telemetry_source": source,
            "sites_file_sha256": hashlib.sha256(
                json.dumps([(s.name, s.url, s.owner_permission) for s in sites.sites]).encode()
            ).hexdigest(),
            "nvd_snapshot": runner.snapshot_fingerprint(config.snapshot_dir)["fingerprint"],
            "collector_user_agent": Collector(sites.sites, sites.contact).agent
            if source == "collector"
            else None,
            "recon": "crt.sh and exposure data were NOT consulted (neutral placeholder fixtures)",
        },
        "sites": scored,
        "aggregate": scoring.aggregate(scored),
        "not_measured": [
            "how the pipeline fares on sites that are not in this list",
            "components that a site runs but the sites file does not declare (listed as undeclared detections, never scored)",
            "whether CVEs surfaced for distribution packages are really fixed by back-ports (flagged, unverified)",
        ],
    }
    return results, telemetry


def write_outputs(
    results: dict[str, Any],
    telemetry: dict[str, dict[str, Any]],
    out_dir: Path,
    render_md: Callable[[dict[str, Any]], str],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    (out_dir / "results.md").write_text(render_md(results), encoding="utf-8")
    folder = out_dir / "telemetry"
    folder.mkdir(exist_ok=True)
    for name, payload in telemetry.items():
        source = results["run"]["telemetry_source"]
        label = (
            "single GET by the evaluation collector (robots.txt honoured), real site response, "
            if source == "collector"
            else "captured by the extension in the user's own browser, exported from the local database, "
        ) + results["run"]["started_at"][:10]
        document = {
            "_fixture": {"synthetic": False, "label": label, "source": source},
            "payload": payload,
        }
        (folder / f"{name}.json").write_text(
            json.dumps(document, indent=2) + "\n", encoding="utf-8"
        )


def new_out_dir(now: datetime | None = None, root: Path = RESULTS_ROOT) -> Path:
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return root / stamp


def latest_results(root: Path = RESULTS_ROOT) -> Path | None:
    candidates = sorted(root.glob("*/results.json")) if root.is_dir() else []
    return candidates[-1] if candidates else None

"""exposure_lookup - what a third-party index ALREADY knows about a host. A lookup, never a scan.

The target IP comes from the browser telemetry (``remote_ip``); the backend does no DNS resolution.
Live mode defaults to Shodan InternetDB (free, no key); Shodan and Censys are used only when asked
for and keys exist. Private, loopback and other non-public addresses are never sent to a third
party. Fixture mode reads ``evaluation/fixtures/<target>/exposure.json``.

Everything returned is labelled third-party. ``vulnerability_hints`` are the provider's own CVE
claims: they are kept for the reviewer's eyes only and are never used as a verdict (SPEC section 5).
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.clients.censys_client import CensysClient, CensysError
from app.clients.shodan_client import ShodanClient, ShodanError, public_ip
from app.recon.fixtures import FixtureError, load_fixture
from app.recon.parsers import (
    ExposureParsed,
    parse_censys_host,
    parse_internetdb,
    parse_shodan_host,
)
from app.tools.registry import ToolInput, ToolOutput, ToolSpec
from app.tools.runtime import ToolRuntime, get_runtime

NAME = "exposure_lookup"
HINT_LABEL = "Third-party hint from the provider. Not an NVD verdict; never used as one."


class ExposureInput(ToolInput):
    host: str = Field(min_length=1, max_length=253)
    provider: Literal["internetdb", "shodan", "censys", "auto"] = "auto"
    """``auto`` means InternetDB. ``shodan`` / ``censys`` need keys in the environment."""

    def scope_targets(self) -> list[str]:
        return [self.host]


class IndexedService(BaseModel):
    port: int = Field(ge=1, le=65535)
    transport: Literal["tcp", "udp"] = "tcp"
    service: str | None = None
    product: str | None = None
    version: str | None = None
    cpe: str | None = None
    banner: str | None = None


class IndexedProduct(BaseModel):
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    cpe: str | None = None


class ExposureOutput(ToolOutput):
    ip: str | None = None
    provider: str | None = None
    indexed: bool = False
    last_seen: datetime | None = None
    ports: list[int] = Field(default_factory=list)
    services: list[IndexedService] = Field(default_factory=list)
    products: list[IndexedProduct] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    vulnerability_hints: list[str] = Field(default_factory=list)
    hints_label: str = HINT_LABEL
    third_party: bool = True
    note: str | None = None


def _to_output(
    parsed: ExposureParsed, *, source: str, mode: str, note: str | None
) -> ExposureOutput:
    return ExposureOutput(
        status="ok",
        source=source,
        mode=mode,  # type: ignore[arg-type]
        fetched_at=datetime.now(UTC),
        ip=parsed.ip,
        provider=parsed.provider,
        indexed=parsed.indexed,
        last_seen=parsed.last_seen,
        ports=parsed.ports,
        services=[
            IndexedService(
                port=s.port,
                transport=s.transport,  # type: ignore[arg-type]
                service=s.service,
                product=s.product,
                version=s.version,
                cpe=s.cpe,
                banner=s.banner,
            )
            for s in parsed.services
        ],
        products=[
            IndexedProduct(vendor=p.vendor, product=p.product, version=p.version, cpe=p.cpe)
            for p in parsed.products
        ],
        hostnames=parsed.hostnames,
        tags=parsed.tags,
        vulnerability_hints=parsed.hints,
        note=note,
    )


def _empty(source: str, mode: str, note: str, status: str = "ok") -> ExposureOutput:
    return ExposureOutput(
        status=status,  # type: ignore[arg-type]
        source=source,
        mode=mode,  # type: ignore[arg-type]
        fetched_at=datetime.now(UTC),
        note=note,
        message=note,
    )


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip())
    except ValueError:
        return False
    return True


async def exposure_lookup(args: ExposureInput) -> ExposureOutput:
    runtime = get_runtime()
    if runtime.recon_mode == "fixture":
        return _fixture_lookup(args, runtime)
    return await _live_lookup(args, runtime)


def _fixture_lookup(args: ExposureInput, runtime: ToolRuntime) -> ExposureOutput:
    source = f"fixture:{runtime.fixture_target}/exposure.json"
    if runtime.fixture_target is None:
        return _empty(source, "fixture", "fixture mode needs a fixture target", "error")
    try:
        raw = load_fixture(runtime.fixtures_dir, runtime.fixture_target, "exposure")
    except FixtureError as exc:
        return _empty(source, "fixture", str(exc), "error")
    host = args.host.strip().lower()
    parsed = parse_internetdb(raw, host if _is_ip(host) else None)
    if _is_ip(host):
        if parsed.ip and parsed.ip != str(ipaddress.ip_address(host)):
            return _empty(source, "fixture", "the fixture describes a different address")
    elif host not in {h.lower() for h in parsed.hostnames}:
        return _empty(
            source,
            "fixture",
            "hostname given and no DNS resolution is performed; pass the IP from the telemetry",
        )
    return _to_output(parsed, source=source, mode="fixture", note="recorded fixture data")


async def _live_lookup(args: ExposureInput, runtime: ToolRuntime) -> ExposureOutput:
    host = args.host.strip()
    if not _is_ip(host):
        return _empty(
            "none",
            "live",
            "hostname given: the backend does not resolve DNS; pass the IP from the telemetry",
        )
    if public_ip(host) is None:
        return _empty(
            "none",
            "live",
            "private or reserved address: third-party indexes do not know it, and it is never "
            "sent to a third party. No request was made.",
        )
    settings = runtime.settings
    provider = "internetdb" if args.provider == "auto" else args.provider
    try:
        if provider == "internetdb":
            client = ShodanClient()
            try:
                raw = await run_in_threadpool(client.internetdb, host)
            finally:
                client.close()
            parsed = parse_internetdb(raw, host)
            source = "shodan_internetdb"
        elif provider == "shodan":
            key = settings.shodan_api_key.get_secret_value()
            if not key:
                return _empty("shodan", "live", "SHODAN_API_KEY is not set", "error")
            shodan = ShodanClient(key)
            try:
                raw = await run_in_threadpool(shodan.host, host)
            finally:
                shodan.close()
            parsed = parse_shodan_host(raw, host)
            source = "shodan_api"
        else:
            api_id = settings.censys_api_id.get_secret_value()
            secret = settings.censys_api_secret.get_secret_value()
            if not (api_id and secret):
                return _empty(
                    "censys", "live", "CENSYS_API_ID / CENSYS_API_SECRET are not set", "error"
                )
            censys = CensysClient(api_id, secret)
            try:
                raw = await run_in_threadpool(censys.host, host)
            finally:
                censys.close()
            parsed = parse_censys_host(raw, host)
            source = "censys_api"
    except (ShodanError, CensysError) as exc:
        return _empty(provider, "live", f"{provider} lookup failed: {exc}", "error")
    note = None if parsed.indexed else "the provider has no data for this address"
    return _to_output(parsed, source=source, mode="live", note=note)


SPEC = ToolSpec(
    name=NAME,
    description=(
        "Report what Shodan InternetDB, Shodan or Censys have already indexed for an IP address. "
        "Reads the provider's stored data; the host itself is never contacted. Results are "
        "third-party data and vulnerability hints are not verdicts."
    ),
    read_only=True,
    sends_packets_to_target=False,
    input_model=ExposureInput,
    output_model=ExposureOutput,
    handler=exposure_lookup,
    data_sources=(
        "Shodan InternetDB",
        "Shodan REST API (optional)",
        "Censys REST API (optional)",
        "recorded fixtures (fixture mode)",
    ),
)

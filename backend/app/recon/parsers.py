"""Parsers for third-party recon responses. Pure functions: no network, never raise on bad data.

Everything parsed here comes from a semi-trusted third party (or a fixture) and is treated as
evidence, never as instructions: strings are cleaned and length-capped, identifiers are validated,
malformed rows are skipped and counted, and provider vulnerability lists are kept only as labelled
*hints* that no verdict ever uses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.scope import ScopeValidator
from app.security import sanitize_telemetry

MAX_CERTIFICATES = 200
MAX_NAMES = 2000
MAX_HINTS = 100
MAX_SERVICES = 100
MAX_BANNER = 200

_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _text(value: Any, limit: int = 300) -> str:
    cleaned = sanitize_telemetry(str(value)) if value is not None else ""
    return cleaned[:limit] if isinstance(cleaned, str) else ""


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


# ----------------------------------------------------------------------------- crt.sh


@dataclass(frozen=True, slots=True)
class CertRecord:
    id: int
    common_name: str
    name_value: str
    issuer: str
    not_before: datetime | None
    not_after: datetime | None


@dataclass(slots=True)
class CrtShParsed:
    names: list[str] = field(default_factory=list)  # concrete hostnames, deduped, sorted
    wildcards: list[str] = field(default_factory=list)  # "*.example.com" entries, kept apart
    certificates: list[CertRecord] = field(default_factory=list)
    rows_seen: int = 0
    rows_skipped: int = 0
    names_dropped: int = 0  # emails, IPs, junk found in name_value


def split_names(value: Any) -> list[str]:
    """crt.sh puts several names in one ``name_value`` separated by newlines."""
    if not isinstance(value, str):
        return []
    return [part.strip().lower().rstrip(".") for part in value.splitlines() if part.strip()]


def parse_crtsh(rows: Any) -> CrtShParsed:
    result = CrtShParsed()
    if not isinstance(rows, list):
        return result
    names: set[str] = set()
    wildcards: set[str] = set()
    certs: dict[int, CertRecord] = {}
    for row in rows:
        result.rows_seen += 1
        if not isinstance(row, dict):
            result.rows_skipped += 1
            continue
        cert_id = row.get("id")
        raw_names = split_names(row.get("name_value")) + split_names(row.get("common_name"))
        if not raw_names and not isinstance(cert_id, int):
            result.rows_skipped += 1
            continue
        for name in raw_names:
            if name.startswith("*."):
                base = name[2:]
                if _HOSTNAME.match(base):
                    wildcards.add(name)
                else:
                    result.names_dropped += 1
            elif _HOSTNAME.match(name):
                names.add(name)
            else:
                result.names_dropped += 1
        if isinstance(cert_id, int) and not isinstance(cert_id, bool) and cert_id not in certs:
            certs[cert_id] = CertRecord(
                id=cert_id,
                common_name=_text(row.get("common_name"), 253),
                name_value=_text(row.get("name_value"), 600),
                issuer=_text(row.get("issuer_name"), 300),
                not_before=_parse_time(row.get("not_before")),
                not_after=_parse_time(row.get("not_after")),
            )
    result.names = sorted(names)[:MAX_NAMES]
    result.wildcards = sorted(wildcards)[:MAX_NAMES]
    newest_first = sorted(certs.values(), key=lambda c: c.id, reverse=True)
    result.certificates = newest_first[:MAX_CERTIFICATES]
    return result


def tag_scope(names: list[str], scope: ScopeValidator) -> list[tuple[str, bool]]:
    """(name, in_scope) pairs. Out-of-scope names are reported but never followed."""
    return [(name, scope.is_in_scope(name)) for name in names]


# ----------------------------------------------------------------------------- exposure


@dataclass(frozen=True, slots=True)
class IndexedProduct:
    vendor: str | None
    product: str | None
    version: str | None
    cpe: str | None


@dataclass(frozen=True, slots=True)
class ServiceRecord:
    port: int
    transport: str = "tcp"
    service: str | None = None
    product: str | None = None
    version: str | None = None
    cpe: str | None = None
    banner: str | None = None


@dataclass(slots=True)
class ExposureParsed:
    provider: str
    ip: str | None = None
    last_seen: datetime | None = None
    ports: list[int] = field(default_factory=list)
    services: list[ServiceRecord] = field(default_factory=list)
    products: list[IndexedProduct] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)  # provider CVE claims: HINTS, never verdicts
    indexed: bool = True


def _ports(value: Any) -> list[int]:
    if not isinstance(value, list):
        return []
    return sorted(
        {p for p in value if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536}
    )


def _hints(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    found = {
        v.strip().upper() for v in value if isinstance(v, str) and _CVE_ID.match(v.strip().upper())
    }
    return sorted(found)[:MAX_HINTS]


def _strings(value: Any, limit: int = 100, length: int = 253) -> list[str]:
    if not isinstance(value, list):
        return []
    return [_text(v, length) for v in value if isinstance(v, str) and v.strip()][:limit]


def cpe_uri_to_product(uri: str) -> IndexedProduct | None:
    """``cpe:/a:apache:http_server:2.4.49`` (2.2 URI) or a 2.3 string -> vendor/product/version."""
    if not isinstance(uri, str):
        return None
    parts = uri.strip().split(":")
    if len(parts) >= 13 and parts[1] == "2.3":  # cpe:2.3:a:vendor:product:version:...
        vendor, product, version = parts[3], parts[4], parts[5]
    elif len(parts) >= 4 and parts[0] == "cpe" and parts[1].startswith("/"):  # cpe:/a:v:p[:ver]
        vendor, product = parts[2], parts[3]
        version = parts[4] if len(parts) > 4 else ""
    else:
        return None
    if not vendor or not product:
        return None
    version = None if version in ("", "*", "-") else version
    return IndexedProduct(vendor.lower(), product.lower(), version, _text(uri, 200))


def parse_internetdb(raw: Any, requested_ip: str | None = None) -> ExposureParsed:
    out = ExposureParsed(provider="internetdb", ip=requested_ip)
    known_keys = {"ip", "ports", "cpes", "hostnames", "tags", "vulns"}
    if not isinstance(raw, dict) or not known_keys & set(raw):
        out.indexed = False  # includes InternetDB's {"detail": "No information available"}
        return out
    ip = raw.get("ip")
    out.ip = _text(ip, 64) if isinstance(ip, str) else requested_ip
    out.ports = _ports(raw.get("ports"))
    out.services = [ServiceRecord(port=p) for p in out.ports[:MAX_SERVICES]]
    out.hostnames = _strings(raw.get("hostnames"))
    out.tags = _strings(raw.get("tags"), 30, 40)
    out.hints = _hints(raw.get("vulns"))
    products = (cpe_uri_to_product(c) for c in raw.get("cpes", []) if isinstance(c, str))
    out.products = [p for p in products if p is not None][:50]
    return out


def parse_shodan_host(raw: Any, requested_ip: str | None = None) -> ExposureParsed:
    out = ExposureParsed(provider="shodan", ip=requested_ip)
    shodan_keys = {"ip_str", "ports", "data", "hostnames", "tags", "vulns"}
    if not isinstance(raw, dict) or not shodan_keys & set(raw):
        out.indexed = False
        return out
    out.ip = _text(raw.get("ip_str"), 64) or requested_ip
    out.last_seen = _parse_time(raw.get("last_update"))
    out.ports = _ports(raw.get("ports"))
    out.hostnames = _strings(raw.get("hostnames"))
    out.tags = _strings(raw.get("tags"), 30, 40)
    out.hints = _hints(
        raw.get("vulns") if isinstance(raw.get("vulns"), list) else list(raw.get("vulns") or {})
    )
    for item in raw.get("data", []) if isinstance(raw.get("data"), list) else []:
        if not isinstance(item, dict):
            continue
        port = item.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
            continue
        cpes = item.get("cpe23") or item.get("cpe") or []
        cpe = cpes[0] if isinstance(cpes, list) and cpes and isinstance(cpes[0], str) else None
        version = item.get("version")
        product = item.get("product")
        banner = item.get("data")
        out.services.append(
            ServiceRecord(
                port=port,
                transport="udp" if item.get("transport") == "udp" else "tcp",
                service=_text(item.get("_shodan", {}).get("module"), 60) or None
                if isinstance(item.get("_shodan"), dict)
                else None,
                product=_text(product, 100) if isinstance(product, str) else None,
                version=_text(version, 60) if isinstance(version, str) else None,
                cpe=_text(cpe, 200) if cpe else None,
                banner=_text(banner, MAX_BANNER) if isinstance(banner, str) else None,
            )
        )
        for c in cpes if isinstance(cpes, list) else []:
            parsed = cpe_uri_to_product(c)
            if parsed is not None:
                out.products.append(parsed)
    out.services = out.services[:MAX_SERVICES]
    out.products = list(dict.fromkeys(out.products))[:50]
    return out


def parse_censys_host(raw: Any, requested_ip: str | None = None) -> ExposureParsed:
    out = ExposureParsed(provider="censys", ip=requested_ip)
    result = raw.get("result") if isinstance(raw, dict) else None
    if not isinstance(result, dict) or not result:
        out.indexed = False
        return out
    out.ip = _text(result.get("ip"), 64) or requested_ip
    out.last_seen = _parse_time(result.get("last_updated_at"))
    names = (
        result.get("dns", {}).get("reverse_dns", {}).get("names")
        if isinstance(result.get("dns"), dict)
        else None
    )
    out.hostnames = _strings(names)
    for svc in result.get("services", []) if isinstance(result.get("services"), list) else []:
        if not isinstance(svc, dict):
            continue
        port = svc.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
            continue
        software = (
            [s for s in svc.get("software", []) if isinstance(s, dict)]
            if isinstance(svc.get("software"), list)
            else []
        )
        first = software[0] if software else {}
        cpe = first.get("uniform_resource_identifier")
        banner = svc.get("banner")
        out.services.append(
            ServiceRecord(
                port=port,
                transport="udp"
                if str(svc.get("transport_protocol", "")).upper() == "UDP"
                else "tcp",
                service=_text(svc.get("service_name"), 60) or None,
                product=_text(first.get("product"), 100) or None,
                version=_text(first.get("version"), 60) or None,
                cpe=_text(cpe, 200) if isinstance(cpe, str) else None,
                banner=_text(banner, MAX_BANNER) if isinstance(banner, str) else None,
            )
        )
        for item in software:
            parsed = cpe_uri_to_product(item.get("uniform_resource_identifier"))  # type: ignore[arg-type]
            if parsed is not None:
                out.products.append(parsed)
    out.ports = sorted({s.port for s in out.services})
    out.services = out.services[:MAX_SERVICES]
    out.products = list(dict.fromkeys(out.products))[:50]
    return out

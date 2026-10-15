"""The sites file: who may be evaluated, and what is truly deployed there.

``evaluation/real_sites.yaml`` (git-ignored; copy ``real_sites.example.yaml``) lists the sites. A site
is only accepted when ``owner_permission`` is exactly ``own`` or ``explicit_permission_testing_site``;
anything else refuses the WHOLE run before a single request is made. The sites file is also the list
of hosts the collector may contact: no other host is ever requested.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

HERE = Path(__file__).resolve().parents[1]
REPO_ROOT = HERE.parent
DEFAULT_CONFIG = HERE / "real_sites.yaml"
EXAMPLE_CONFIG = HERE / "real_sites.example.yaml"
TECH_RULES = REPO_ROOT / "backend" / "app" / "tools" / "data" / "tech_rules.json"

ALLOWED_PERMISSIONS = ("own", "explicit_permission_testing_site")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,39}$")


class ConfigError(Exception):
    """The sites file is missing, malformed or lists something that must not be evaluated."""


class PermissionRefused(ConfigError):
    """A site has no valid ``owner_permission``; the run is refused."""


@dataclass(frozen=True, slots=True)
class TrueComponent:
    product: str  # a technology id of the fingerprint rules, e.g. "nginx", "jquery"
    version: str | None  # None = hidden/unknown by design (the system must not assert one)
    source_of_truth: str


@dataclass(frozen=True, slots=True)
class Site:
    name: str
    url: str
    host: str
    scheme: str
    port: int | None
    owner_permission: str
    true_components: tuple[TrueComponent, ...]
    notes: str = ""

    def origin(self) -> str:
        netloc = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{netloc}" + (f":{self.port}" if self.port else "")


@dataclass(frozen=True, slots=True)
class SitesFile:
    contact: str
    sites: tuple[Site, ...] = field(default_factory=tuple)


def known_products(path: Path = TECH_RULES) -> dict[str, str]:
    """Technology id -> display name, from the fingerprint rules."""
    data = json.loads(path.read_text(encoding="utf-8"))
    rules = data if isinstance(data, list) else data.get("technologies", data)
    items = rules if isinstance(rules, list) else list(rules.values())
    return {r["id"]: r.get("name", r["id"]) for r in items if isinstance(r, dict) and "id" in r}


def _text(value: Any, what: str, *, limit: int = 300) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{what} must be a non-empty text")
    return value.strip()[:limit]


def _component(raw: Any, site: str, products: dict[str, str]) -> TrueComponent:
    if not isinstance(raw, dict):
        raise ConfigError(f"site {site}: each true_components entry must be a mapping")
    product = _text(raw.get("product"), f"site {site}: product")
    if product not in products:
        raise ConfigError(
            f"site {site}: unknown product {product!r}; use one of: {', '.join(sorted(products))}"
        )
    version = raw.get("version")
    if version is not None:
        version = str(version).strip()
        if not version:
            version = None
    source = raw.get("source_of_truth")
    if version is not None:
        source = _text(source, f"site {site}: source_of_truth of {product}")
    else:
        source = str(source or "version hidden / not known to outsiders")[:300]
    return TrueComponent(product, version, source)


def parse_sites(data: Any, products: dict[str, str] | None = None) -> SitesFile:
    """Validate a parsed sites file. Raises ``PermissionRefused`` or ``ConfigError``."""
    products = products or known_products()
    if not isinstance(data, dict) or not isinstance(data.get("sites"), list):
        raise ConfigError("the sites file must be a mapping with a 'sites' list")
    contact = _text(data.get("contact", "not specified"), "contact", limit=120)
    sites: list[Site] = []
    names: set[str] = set()
    hosts: set[str] = set()
    for index, raw in enumerate(data["sites"], start=1):
        if not isinstance(raw, dict):
            raise ConfigError(f"site #{index} must be a mapping")
        name = _text(raw.get("name"), f"site #{index}: name", limit=40)
        if not _NAME.match(name):
            raise ConfigError(f"site {name!r}: use letters, digits, '.', '_' or '-' only")
        permission = raw.get("owner_permission")
        if permission not in ALLOWED_PERMISSIONS:
            raise PermissionRefused(
                f"site {name!r}: owner_permission is {permission!r}; it must be exactly one of "
                f"{', '.join(repr(p) for p in ALLOWED_PERMISSIONS)}. Nothing was requested."
            )
        url = _text(raw.get("url"), f"site {name}: url", limit=500)
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ConfigError(f"site {name}: url must be an http(s) address with a host")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ConfigError(
                f"site {name}: url must not contain credentials, a query or a fragment"
            )
        host = parts.hostname.lower()
        if name in names:
            raise ConfigError(f"duplicate site name {name!r}")
        if host in hosts:
            raise ConfigError(
                f"site {name}: host {host!r} is listed twice (one request per site, so one site per host)"
            )
        names.add(name)
        hosts.add(host)
        raw_components = raw.get("true_components", [])
        if not isinstance(raw_components, list):
            raise ConfigError(f"site {name}: true_components must be a list")
        sites.append(
            Site(
                name=name,
                url=url,
                host=host,
                scheme=parts.scheme,
                port=parts.port,
                owner_permission=permission,
                true_components=tuple(_component(c, name, products) for c in raw_components),
                notes=str(raw.get("notes", ""))[:500],
            )
        )
    if not sites:
        raise ConfigError("the sites file lists no site")
    return SitesFile(contact, tuple(sites))


def load_sites(path: Path = DEFAULT_CONFIG) -> SitesFile:
    if not path.is_file():
        raise ConfigError(
            f"no sites file at {path}. Copy evaluation/real_sites.example.yaml to "
            "evaluation/real_sites.yaml and list your own sites (it is git-ignored)."
        )
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path.name} is not valid YAML: {exc}") from exc
    return parse_sites(data)

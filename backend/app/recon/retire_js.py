"""JavaScript library detection from script URLs with Retire.js advisory data. Pure, no network.

The extension captures script URLs, not script bodies, so only the Retire.js ``uri`` and
``filename`` extractors can be used (``backend/app/tools/data/retire_js_lite.json``, trimmed from
https://github.com/RetireJS/retire.js, Apache-2.0; rebuild: ``scripts/build_retire_data.py``).

What it does and does not claim:

* A library and version are reported only when a URL pattern captured a version that the project's
  version parser can order. No version in the URL means no version and no advisories.
* Advisories are Retire.js's own statement about affected ranges. They are *hints*: they are not
  checked against the NVD snapshot and must not be shown as verified findings. A CVE id from here
  can be handed to the CVE gate, which decides whether it is real.
* Everything read here is untrusted target data: URLs are length-capped, the pattern count is
  bounded, and the patterns come from a file we ship, never from the page.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.grounding.versions import compare_versions, parse_version

DATA_PATH = Path(__file__).resolve().parents[1] / "tools" / "data" / "retire_js_lite.json"
MAX_SCRIPTS = 200
MAX_URL = 1024
MARK = "\u00a7\u00a7version\u00a7\u00a7"
VERSION_GROUP = r"(?P<version>\d+(?:\.\d+){1,3}(?:[-.]?(?:rc|beta|alpha|b|a)\.?\d+)?)"
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True, slots=True)
class Advisory:
    severity: str
    cves: tuple[str, ...]
    ghsa: str | None
    summary: str
    at_or_above: str | None
    below: str | None


@dataclass(frozen=True, slots=True)
class Library:
    name: str
    npm: str | None
    patterns: tuple[re.Pattern[str], ...]
    advisories: tuple[Advisory, ...]


@dataclass(slots=True)
class JsDetection:
    library: str
    npm: str | None
    version: str
    url: str
    advisories: list[Advisory] = field(default_factory=list)

    @property
    def cves(self) -> list[str]:
        return sorted({c for a in self.advisories for c in a.cves})

    @property
    def worst_severity(self) -> str | None:
        ranked = sorted(self.advisories, key=lambda a: -SEVERITY_ORDER.get(a.severity, 0))
        return ranked[0].severity if ranked else None


def _compile(pattern: str) -> re.Pattern[str] | None:
    # Retire patterns are written for a version marker; make it a named capture group.
    # Patterns that already bring their own capture parens around the marker are accepted too.
    source = pattern.replace(f"({MARK})", MARK).replace(MARK, VERSION_GROUP)
    try:
        return re.compile(source, re.IGNORECASE)
    except re.error:
        return None


@lru_cache(maxsize=1)
def load_library_data(path: Path | None = None) -> tuple[Library, ...]:
    raw = json.loads((path or DATA_PATH).read_text(encoding="utf-8"))
    libraries: list[Library] = []
    for name, entry in sorted(raw.get("libraries", {}).items()):
        patterns = [p for p in (_compile(x) for x in entry.get("patterns", [])) if p]
        npm = entry.get("npm")
        names = {npm, name.lower(), name.lower().removesuffix(".js")}
        for package in sorted(n for n in names if isinstance(n, str)):
            if not re.fullmatch(r"(?:@[a-z0-9-]+/)?[a-z0-9._-]+", package):
                continue
            # jsDelivr / unpkg style: /npm/<package>@<version>/ and /<package>@<version>/.
            # Retire.js's own list covers this for only a few packages, so add it for all.
            generic = _compile(rf"[/]{re.escape(package)}@{MARK}(?=[/])")
            if generic:
                patterns.append(generic)
            # cdnjs / Google Hosted Libraries: /ajax/libs/<package>/<version>/
            hosted = _compile(rf"/ajax/libs/{re.escape(package)}/{MARK}(?=/)")
            if hosted:
                patterns.append(hosted)
        patterns = tuple(patterns)
        if not patterns:
            continue
        advisories = tuple(
            Advisory(
                severity=str(a.get("severity") or "unknown"),
                cves=tuple(a.get("cve") or ()),
                ghsa=a.get("ghsa"),
                summary=str(a.get("summary") or ""),
                at_or_above=a.get("atOrAbove"),
                below=a.get("below"),
            )
            for a in entry.get("advisories", [])
        )
        libraries.append(Library(name, entry.get("npm"), patterns, advisories))
    return tuple(libraries)


def affects(advisory: Advisory, version: str) -> bool:
    """True when ``version`` falls in the advisory's [atOrAbove, below) range."""
    if advisory.below is None and advisory.at_or_above is None:
        return False
    if advisory.at_or_above is not None:
        low = compare_versions(version, advisory.at_or_above)
        if low is None or low < 0:
            return False
    if advisory.below is not None:
        high = compare_versions(version, advisory.below)
        if high is None or high >= 0:
            return False
    return True


def detect_js_libraries(
    script_urls: list[str] | None, *, libraries: tuple[Library, ...] | None = None
) -> list[JsDetection]:
    """Libraries recognised in script URLs, with the advisories that cover the detected version."""
    libraries = libraries if libraries is not None else load_library_data()
    raw = script_urls if isinstance(script_urls, list) else []
    urls = [u[:MAX_URL] for u in raw[:MAX_SCRIPTS] if isinstance(u, str) and u]
    found: dict[tuple[str, str], JsDetection] = {}
    for url in urls:
        # Query strings are not part of a file name and invite false matches (?ver=...).
        path = url.split("#", 1)[0].split("?", 1)[0]
        for lib in libraries:
            for pattern in lib.patterns:
                match = pattern.search(path)
                if match is None:
                    continue
                version = match.group("version")
                if parse_version(version) is None:
                    continue
                key = (lib.name, version)
                if key not in found:
                    hits = [a for a in lib.advisories if affects(a, version)]
                    found[key] = JsDetection(lib.name, lib.npm, version, path, hits)
                break
    return sorted(found.values(), key=lambda d: (d.library, d.version))


def as_dicts(detections: list[JsDetection]) -> list[dict[str, Any]]:
    return [
        {
            "library": d.library,
            "version": d.version,
            "url": d.url,
            "worst_severity": d.worst_severity,
            "cves": d.cves,
            "advisories": len(d.advisories),
        }
        for d in detections
    ]

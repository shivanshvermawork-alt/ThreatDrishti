"""A small reader for Wappalyzer-format technology files, used ONLY as an evaluation baseline.

The rule files are not vendored: they are GPL-3.0 (enthec/webappanalyzer, the community fork of
Wappalyzer) and this project is not. ``fetch`` downloads them at run time into a folder the
person chooses; nothing downloaded is shipped.

It understands the evidence the extension captures and no more: ``headers`` (response headers),
``scriptSrc`` (script URLs), and ``cookies`` (names only; a pattern that needs a cookie VALUE
cannot be checked and is counted, not guessed). ``html``, ``meta``, ``dom`` and ``js`` rules need
the page body and are skipped; the count of skipped rules is reported so the comparison states what
Wappalyzer could not do from the same input. Version extraction follows Wappalyzer's
``\\;version:\\1`` syntax, including fixed text and the ``\\1?a:b`` ternary.
"""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

RAW_BASE = "https://raw.githubusercontent.com/enthec/webappanalyzer/main/src/technologies/"
FILES = ["_"] + [chr(c) for c in range(ord("a"), ord("z") + 1)]
MAX_TEXT = 2048
USER_AGENT = "threatdrishti-evaluation/1.0 (baseline rule download)"


@dataclass(slots=True)
class WappResult:
    name: str
    version: str | None
    evidence: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Compiled:
    regex: re.Pattern[str]
    version_expr: str | None
    confidence: int


def fetch(directory: Path, *, timeout: float = 30.0) -> int:
    """Download the technology files; returns how many were written."""
    directory.mkdir(parents=True, exist_ok=True)
    written = 0
    for stem in FILES:
        request = urllib.request.Request(  # noqa: S310 - fixed https base
            f"{RAW_BASE}{stem}.json", headers={"User-Agent": USER_AGENT}
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            (directory / f"{stem}.json").write_bytes(response.read())
        written += 1
    return written


def load_directory(directory: Path) -> dict[str, dict[str, Any]]:
    techs: dict[str, dict[str, Any]] = {}
    for path in sorted(directory.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            techs.update({k: v for k, v in data.items() if isinstance(v, dict)})
    return techs


def compile_pattern(raw: str) -> Compiled | None:
    """Split ``regex\\;version:\\1\\;confidence:50`` and compile the regex (case-insensitive)."""
    parts = raw.split("\\;")
    version_expr: str | None = None
    confidence = 100
    for extra in parts[1:]:
        key, _, value = extra.partition(":")
        if key == "version":
            version_expr = value
        elif key == "confidence" and value.isdigit():
            confidence = int(value)
    try:
        return Compiled(re.compile(parts[0], re.IGNORECASE), version_expr, confidence)
    except re.error:
        return None


def _version(match: re.Match[str], expr: str | None) -> str | None:
    if not expr:
        return None
    ternary = re.fullmatch(r"\\(\d)\?([^:]*):(.*)", expr)
    if ternary:
        group = int(ternary.group(1))
        has = group <= (match.re.groups) and match.group(group)
        return (ternary.group(2) if has else ternary.group(3)) or None

    def sub(m: re.Match[str]) -> str:
        group = int(m.group(1))
        return (match.group(group) or "") if group <= match.re.groups else ""

    text = re.sub(r"\\(\d)", sub, expr).strip()
    return text or None


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


@dataclass(slots=True)
class Engine:
    techs: dict[str, dict[str, Any]]
    skipped_rules: int = 0
    unusable_cookie_rules: int = 0

    def detect(
        self,
        headers: dict[str, str],
        script_urls: list[str],
        cookie_names: list[str],
    ) -> list[WappResult]:
        results: list[WappResult] = []
        lowered = {str(k).lower(): str(v)[:MAX_TEXT] for k, v in (headers or {}).items()}
        cookies = {str(c).lower() for c in cookie_names or []}
        for name, tech in self.techs.items():
            hits: list[tuple[str, str | None]] = []
            for raw_name, patterns in (tech.get("headers") or {}).items():
                value = lowered.get(raw_name.lower())
                if value is None:
                    continue
                for raw in [""] if patterns in ("", None) else _as_list(patterns):
                    comp = compile_pattern(raw)
                    match = comp.regex.search(value) if comp else None
                    if match and comp:
                        hits.append((f"header {raw_name}", _version(match, comp.version_expr)))
            for raw in _as_list(tech.get("scriptSrc")):
                comp = compile_pattern(raw)
                if comp is None:
                    continue
                for url in (script_urls or [])[:200]:
                    match = comp.regex.search(url[:MAX_TEXT])
                    if match:
                        hits.append((f"script {url[:80]}", _version(match, comp.version_expr)))
            cookie_rules = tech.get("cookies") or {}
            for cookie_name, pattern in (
                cookie_rules.items() if isinstance(cookie_rules, dict) else []
            ):
                if cookie_name.lower() in cookies:
                    if pattern in ("", None):
                        hits.append((f"cookie {cookie_name}", None))
                    else:
                        self.unusable_cookie_rules += 1  # needs the cookie value, never captured
            if hits:
                versions = [v for _, v in hits if v]
                results.append(
                    WappResult(
                        name, max(versions, key=len) if versions else None, [e for e, _ in hits][:5]
                    )
                )
        results.sort(key=lambda r: r.name)
        return results

    def count_skipped(self) -> int:
        total = 0
        for tech in self.techs.values():
            for key in ("html", "meta", "dom", "js", "text", "css", "scripts", "url"):
                value = tech.get(key)
                total += len(value) if isinstance(value, (list, dict)) else (1 if value else 0)
        self.skipped_rules = total
        return total

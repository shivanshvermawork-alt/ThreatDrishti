"""Technology fingerprinting from telemetry the browser already captured. Pure, no network.

Rules live in ``app/tools/data/tech_rules.json`` (our own, ~30 technologies). The engine:

* matches each rule against headers / script URLs / DOM markers / cookie names;
* gives a technology a confidence from its distinct evidence items using noisy-OR
  (``1 - prod(1 - weight)``, capped at 0.99) - more independent evidence never lowers it;
* reports a version ONLY when a rule captured one from the evidence, the version has enough
  segments (partial versions like ``7.4`` are ignored) and can be ordered by the matcher's version
  parser. No version in the evidence means no version in the output. Conflicting versions of equal
  weight give no version at all.

Everything it reads is untrusted target data: inputs are length-capped and the regexes are simple
(no nested quantifiers; a test runs them on adversarial strings).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.grounding.versions import parse_version

RULES_PATH = Path(__file__).resolve().parents[1] / "tools" / "data" / "tech_rules.json"

MAX_HEADERS = 100
MAX_SCRIPTS = 200
MAX_MARKERS = 200
MAX_COOKIES = 100
MAX_HEADER_VALUE = 512
MAX_URL = 1024
MAX_MARKER = 512
MAX_COOKIE_NAME = 128
MAX_DETAIL = 200
CONFIDENCE_CAP = 0.99
DEFAULT_MIN_SEGMENTS = 3

SOURCES = ("header", "script", "dom", "cookie")


@dataclass(frozen=True, slots=True)
class Rule:
    tech_id: str
    index: int
    source: str
    regex: re.Pattern[str]
    weight: float
    header_name: str | None = None

    @property
    def rule_id(self) -> str:
        return f"{self.tech_id}#{self.index}"

    @property
    def has_version(self) -> bool:
        return "version" in self.regex.groupindex


@dataclass(frozen=True, slots=True)
class TechDef:
    id: str
    name: str
    category: str
    cpe: tuple[tuple[str, str], ...]
    min_segments: int
    rules: tuple[Rule, ...]


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    source: str
    detail: str
    weight: float
    rule_id: str
    version: str | None = None


@dataclass(slots=True)
class Detection:
    tech: TechDef
    confidence: float
    version: str | None
    evidence: list[EvidenceItem] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@lru_cache(maxsize=1)
def load_rules(path: Path = RULES_PATH) -> tuple[TechDef, ...]:
    data = json.loads(path.read_text(encoding="utf-8"))
    version_group = data["version_pattern"]
    techs: list[TechDef] = []
    for entry in data["technologies"]:
        rules: list[Rule] = []
        for index, raw in enumerate(entry["rules"]):
            if raw["source"] not in SOURCES:
                raise ValueError(f"{entry['id']}: unknown rule source {raw['source']!r}")
            weight = float(raw["weight"])
            if not 0.0 < weight < 1.0:
                raise ValueError(f"{entry['id']}: weight must be between 0 and 1")
            pattern = raw["regex"].replace("{V}", version_group)
            flags = 0 if raw["source"] == "cookie" else re.IGNORECASE
            rules.append(
                Rule(
                    entry["id"],
                    index,
                    raw["source"],
                    re.compile(pattern, flags),
                    weight,
                    raw.get("name", "").lower() or None,
                )
            )
        techs.append(
            TechDef(
                entry["id"],
                entry["name"],
                entry["category"],
                tuple((v, p) for v, p in entry.get("cpe", [])),
                int(entry.get("min_segments", DEFAULT_MIN_SEGMENTS)),
                tuple(rules),
            )
        )
    return tuple(techs)


def _clip(text: str, limit: int) -> str:
    return text[:limit]


def _clean(text: str) -> str:
    return "".join(ch for ch in text if ch.isprintable())


def _targets(
    headers: dict[str, str],
    script_urls: list[str],
    dom_markers: list[str],
    cookie_names: list[str],
) -> list[tuple[str, str | None, str]]:
    """(source, header_name, text) for every input value, capped and cleaned."""
    items: list[tuple[str, str | None, str]] = []
    for name, value in list(headers.items())[:MAX_HEADERS]:
        if isinstance(name, str) and isinstance(value, str):
            items.append(("header", name.strip().lower(), _clean(_clip(value, MAX_HEADER_VALUE))))
    for source, values, limit in (
        ("script", script_urls[:MAX_SCRIPTS], MAX_URL),
        ("dom", dom_markers[:MAX_MARKERS], MAX_MARKER),
        ("cookie", cookie_names[:MAX_COOKIES], MAX_COOKIE_NAME),
    ):
        items.extend((source, None, _clean(_clip(v, limit))) for v in values if isinstance(v, str))
    return [(s, n, t) for s, n, t in items if t]


def _segments(version: str) -> int:
    return len(re.findall(r"\d+", version.split("-", 1)[0].rstrip("abcdefghijklmnopqrstuvwxyz")))


def detect(
    headers: dict[str, str] | None = None,
    script_urls: list[str] | None = None,
    dom_markers: list[str] | None = None,
    cookie_names: list[str] | None = None,
    *,
    techs: tuple[TechDef, ...] | None = None,
) -> list[Detection]:
    """Technologies recognised in the given telemetry, strongest first. Never raises."""
    techs = techs if techs is not None else load_rules()
    targets = _targets(
        headers if isinstance(headers, dict) else {},
        script_urls if isinstance(script_urls, list) else [],
        dom_markers if isinstance(dom_markers, list) else [],
        cookie_names if isinstance(cookie_names, list) else [],
    )
    detections: list[Detection] = []
    for tech in techs:
        best: dict[tuple[str, str], EvidenceItem] = {}
        for rule in tech.rules:
            for source, header_name, text in targets:
                if source != rule.source or (rule.header_name and header_name != rule.header_name):
                    continue
                match = rule.regex.search(text)
                if match is None:
                    continue
                version = match.groupdict().get("version") if rule.has_version else None
                label = f"header {header_name}: " if source == "header" else f"{source}: "
                item = EvidenceItem(
                    source, _clip(label + text, MAX_DETAIL), rule.weight, rule.rule_id, version
                )
                key = (source, text)
                held = best.get(key)
                # Per input value keep the strongest rule; a versioned hit beats an unversioned one.
                if held is None or (item.version is not None, item.weight) > (
                    held.version is not None,
                    held.weight,
                ):
                    best[key] = item
        if not best:
            continue
        evidence = sorted(best.values(), key=lambda e: (-e.weight, e.source, e.detail))
        miss = 1.0
        for item in evidence:
            miss *= 1.0 - item.weight
        notes: list[str] = []
        version = _choose_version(tech, evidence, notes)
        detections.append(
            Detection(tech, round(min(1.0 - miss, CONFIDENCE_CAP), 4), version, evidence, notes)
        )
    detections.sort(key=lambda d: (-d.confidence, d.tech.id))
    return detections


def _choose_version(tech: TechDef, evidence: list[EvidenceItem], notes: list[str]) -> str | None:
    candidates: dict[str, float] = {}
    for item in evidence:
        if item.version is None:
            continue
        if parse_version(item.version) is None:
            notes.append(f"version {item.version!r} cannot be ordered and was ignored")
            continue
        if _segments(item.version) < tech.min_segments:
            notes.append(
                f"partial version {item.version!r} ignored (need {tech.min_segments} parts)"
            )
            continue
        candidates[item.version] = max(candidates.get(item.version, 0.0), item.weight)
    if not candidates:
        return None
    ranked = sorted(candidates.items(), key=lambda kv: (-kv[1], kv[0]))
    if len(ranked) > 1:
        notes.append("conflicting versions seen: " + ", ".join(v for v, _ in ranked))
        if ranked[0][1] == ranked[1][1]:
            notes.append("equal-strength conflict: no version reported")
            return None
    return ranked[0][0]


def cpe_string(vendor: str, product: str, version: str | None) -> str:
    return f"cpe:2.3:a:{vendor}:{product}:{version or '*'}:*:*:*:*:*:*:*"


def as_dicts(detections: list[Detection]) -> list[dict[str, Any]]:
    return [
        {
            "id": d.tech.id,
            "name": d.tech.name,
            "version": d.version,
            "confidence": d.confidence,
        }
        for d in detections
    ]

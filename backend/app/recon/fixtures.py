"""Recorded / synthetic fixtures for the benchmark targets: ``evaluation/fixtures/<target>/``.

Files per target (each wrapped as ``{"_fixture": {...}, "<key>": <data>}`` so a file always says
whether it is synthetic or recorded):

    meta.json        key "meta"      target description, scope, address, expected technologies
    telemetry.json   key "payload"   what the extension would send (headers, scripts, markers...)
    crtsh.json       key "response"  raw crt.sh JSON rows
    exposure.json    key "response"  raw provider response (Shodan InternetDB format)

Fixture mode reads only these files; nothing here touches the network.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from app.config import REPO_ROOT

DEFAULT_FIXTURES_DIR = REPO_ROOT / "evaluation" / "fixtures"

_KEYS = {"meta": "meta", "telemetry": "payload", "crtsh": "response", "exposure": "response"}
_TARGET = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
MAX_FIXTURE_BYTES = 5 * 1024 * 1024


class FixtureError(Exception):
    """A fixture is missing, oversized or malformed."""


def target_dir(fixtures_dir: Path, target: str) -> Path:
    if not isinstance(target, str) or not _TARGET.match(target):
        raise FixtureError("invalid fixture target name")
    return fixtures_dir / target


def list_targets(fixtures_dir: Path = DEFAULT_FIXTURES_DIR) -> list[str]:
    if not fixtures_dir.is_dir():
        return []
    return sorted(
        p.name for p in fixtures_dir.iterdir() if p.is_dir() and (p / "meta.json").exists()
    )


def load_fixture(fixtures_dir: Path, target: str, kind: str) -> Any:
    """The data of one fixture file (unwrapped). Raises ``FixtureError``."""
    if kind not in _KEYS:
        raise FixtureError(f"unknown fixture kind {kind!r}")
    path = target_dir(fixtures_dir, target) / f"{kind}.json"
    if not path.is_file():
        raise FixtureError(f"fixture not found: {target}/{kind}.json")
    if path.stat().st_size > MAX_FIXTURE_BYTES:
        raise FixtureError(f"fixture too large: {target}/{kind}.json")
    try:
        wrapper = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FixtureError(f"fixture unreadable: {target}/{kind}.json") from exc
    if not isinstance(wrapper, dict) or _KEYS[kind] not in wrapper:
        raise FixtureError(f"fixture {target}/{kind}.json lacks the {_KEYS[kind]!r} key")
    return wrapper[_KEYS[kind]]


def write_fixture(
    fixtures_dir: Path, target: str, kind: str, data: Any, label: dict[str, Any]
) -> Path:
    path = target_dir(fixtures_dir, target) / f"{kind}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    wrapper = {"_fixture": label, _KEYS[kind]: data}
    path.write_text(json.dumps(wrapper, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return path

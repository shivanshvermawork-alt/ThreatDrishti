"""Offline NVD snapshots: one JSON file per product in ``data/nvd_snapshot/``.

File name ``<vendor>__<product>.json``. Content is either the wrapper written by
``sync --save-snapshot``::

    {"snapshot_version": 1, "vendor": "...", "product": "...", "fetched_at": "<ISO UTC>",
     "pages": [<raw NVD API 2.0 response>, ...]}

or a single raw NVD API 2.0 response saved by hand (then the file's mtime is used as the time).
Loading a snapshot never touches the network, so tests and demos run offline.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.config import REPO_ROOT
from app.nvd.products import is_safe_token

SNAPSHOT_VERSION = 1
DEFAULT_SNAPSHOT_DIR = REPO_ROOT / "data" / "nvd_snapshot"


class SnapshotError(Exception):
    """A snapshot file is unreadable or not what it claims to be."""


@dataclass(frozen=True, slots=True)
class Snapshot:
    vendor: str
    product: str
    fetched_at: datetime
    pages: list[dict[str, Any]]
    path: Path


def snapshot_path(directory: Path, vendor: str, product: str) -> Path:
    if not (is_safe_token(vendor) and is_safe_token(product)):
        raise SnapshotError(f"unsafe vendor/product for a file name: {vendor!r} {product!r}")
    return directory / f"{vendor}__{product}.json"


def write_snapshot(
    directory: Path,
    vendor: str,
    product: str,
    pages: list[dict[str, Any]],
    fetched_at: datetime,
) -> Path:
    """Write atomically (temp file then replace) so an interrupted sync never leaves half a file."""
    path = snapshot_path(directory, vendor, product)
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "snapshot_version": SNAPSHOT_VERSION,
        "vendor": vendor,
        "product": product,
        "fetched_at": fetched_at.astimezone(UTC).isoformat(),
        "pages": pages,
    }
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, path)
    return path


def read_snapshot(path: Path) -> Snapshot:
    stem = path.name[: -len(".json")] if path.name.endswith(".json") else path.name
    vendor, sep, product = stem.partition("__")
    if not sep or not (is_safe_token(vendor) and is_safe_token(product)):
        raise SnapshotError(f"{path.name}: file name must be <vendor>__<product>.json")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SnapshotError(f"{path.name}: cannot read as JSON ({type(exc).__name__})") from exc
    if not isinstance(data, dict):
        raise SnapshotError(f"{path.name}: top level must be a JSON object")

    if "pages" in data:
        pages = data["pages"]
        if (
            data.get("snapshot_version") != SNAPSHOT_VERSION
            or not isinstance(pages, list)
            or not all(isinstance(p, dict) for p in pages)
        ):
            raise SnapshotError(f"{path.name}: unsupported snapshot wrapper")
        if (data.get("vendor"), data.get("product")) != (vendor, product):
            raise SnapshotError(f"{path.name}: vendor/product in the file differ from its name")
        raw_time = data.get("fetched_at")
        try:
            fetched_at = datetime.fromisoformat(raw_time) if isinstance(raw_time, str) else None
        except ValueError:
            fetched_at = None
        if fetched_at is None:
            raise SnapshotError(f"{path.name}: missing or invalid fetched_at")
        if fetched_at.tzinfo is None:
            fetched_at = fetched_at.replace(tzinfo=UTC)
    elif isinstance(data.get("vulnerabilities"), list):
        pages = [data]
        fetched_at = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
    else:
        raise SnapshotError(f"{path.name}: neither a snapshot wrapper nor an NVD API response")
    return Snapshot(vendor, product, fetched_at, pages, path)


def list_snapshot_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(directory.glob("*__*.json"))

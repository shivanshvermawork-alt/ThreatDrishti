"""Check the vendored third-party library files of the Docker targets T4 and T5.

``evaluation/docker/vendor_manifest.json`` lists each real library file (unmodified, from the
official npm package), where it came from, its sha256 and the version banner it must contain.
``verify`` re-reads the files and reports every difference; it never touches the network.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

DOCKER_DIR = Path(__file__).resolve().parents[1] / "docker"
MANIFEST = DOCKER_DIR / "vendor_manifest.json"


def load_manifest(path: Path = MANIFEST) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def verify(path: Path = MANIFEST, base: Path = DOCKER_DIR) -> list[str]:
    """Problems found (an empty list means every file matches its manifest entry)."""
    problems: list[str] = []
    manifest = load_manifest(path)
    for entry in manifest["files"]:
        file = base / entry["path"]
        if not file.is_file():
            problems.append(f"{entry['path']}: file is missing")
            continue
        data = file.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != entry["sha256"]:
            problems.append(
                f"{entry['path']}: sha256 {digest[:12]}... != manifest {entry['sha256'][:12]}..."
            )
        if len(data) != entry["bytes"]:
            problems.append(f"{entry['path']}: {len(data)} bytes != manifest {entry['bytes']}")
        if entry["must_contain"].encode() not in data:
            problems.append(
                f"{entry['path']}: does not contain the banner {entry['must_contain']!r}"
            )
        if entry["version"] not in entry["path"]:
            problems.append(
                f"{entry['path']}: the file name does not carry version {entry['version']}"
            )
    return problems


def versions_by_path(path: Path = MANIFEST) -> dict[str, tuple[str, str]]:
    """Published path -> (package, version), for the tests that tie ground truth to the files."""
    return {e["path"]: (e["package"], e["version"]) for e in load_manifest(path)["files"]}

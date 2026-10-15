"""Does every image tag in the compose file exist? Writes ``evaluation/docker/verified_tags.json``.

The compose file is the one source of truth for the tags; ``ground_truth.json`` and ``docs/SPEC.md``
are checked against it by tests. ``docker manifest inspect`` (read-only) asks the registry, and
nothing is pulled or started. If a plain Tomcat tag is not found the report lists which of a few
common suffixed tags DO exist, as evidence, and never changes the compose file by itself.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import docker_ctl

VERIFIED_FILE = docker_ctl.DOCKER_DIR / "verified_tags.json"
SCHEMA = 1
# Suffixes Tomcat images have used for the Java flavour (docker hub "tomcat" tags page).
TOMCAT_SUFFIXES = ("jdk8", "jdk11", "jdk8-openjdk", "jdk11-openjdk", "jre8", "jre11", "jdk8-slim")

Inspect = Callable[[str], docker_ctl.ManifestResult]


def suffix_candidates(image: str) -> list[str]:
    repository, _, tag = image.partition(":")
    if repository != "tomcat" or not tag:
        return []
    return [f"{image}-{suffix}" for suffix in TOMCAT_SUFFIXES]


def check(
    images: dict[str, str] | None = None,
    inspect: Inspect = docker_ctl.manifest_inspect,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Inspect every image of the compose file; returns the document written to disk."""
    if images is None:
        images = docker_ctl.compose_images()
        # services built from a Dockerfile (T6): check the base image they start from
        images.update({f"{name}-base": base for name, base in docker_ctl.build_bases().items()})
    rows: list[dict[str, Any]] = []
    for service, image in images.items():
        result = inspect(image)
        row: dict[str, Any] = {
            "service": service,
            "image": image,
            "status": result.status,
            "detail": result.detail,
        }
        if result.status == "not_found":
            found = [c for c in suffix_candidates(image) if inspect(c).status == "found"]
            if suffix_candidates(image):
                row["suffixed_tags_that_exist"] = found
                row["advice"] = (
                    f"{image} does not exist. Tomcat images carry a Java suffix; these tags exist: "
                    f"{', '.join(found) if found else 'none of ' + ', '.join(suffix_candidates(image))}. "
                    "Pick one, then change it in docker-compose.yml, ground_truth.json and SPEC.md together."
                )
            else:
                row["advice"] = (
                    f"{image} does not exist on its registry: pick an existing tag and change it in "
                    "docker-compose.yml, ground_truth.json and SPEC.md together."
                )
        elif result.status == "error":
            row["advice"] = (
                "Could not ask the registry (network, login or Docker Hub limit). Try again later."
            )
        rows.append(row)
    return {
        "schema": SCHEMA,
        "checked_at": (now or datetime.now(UTC)).isoformat(timespec="seconds"),
        "method": "docker manifest inspect <image> (read-only; nothing is pulled or started)",
        "compose_file": "evaluation/docker/docker-compose.yml",
        "all_found": all(r["status"] == "found" for r in rows),
        "images": rows,
    }


def render_table(doc: dict[str, Any]) -> str:
    lines = [f"Image tags checked {doc['checked_at']} ({doc['method']})", ""]
    width = max((len(r["image"]) for r in doc["images"]), default=10)
    for row in doc["images"]:
        mark = "PASS" if row["status"] == "found" else "FAIL"
        lines.append(f"  {mark}  {row['service']:<8} {row['image']:<{width}}  {row['detail']}")
        if row.get("advice"):
            lines.append(f"        -> {row['advice']}")
    lines.append("")
    lines.append("ALL TAGS FOUND" if doc["all_found"] else "SOME TAGS WERE NOT FOUND")
    return "\n".join(lines)


def write(doc: dict[str, Any], path: Path | None = None) -> None:
    (path or VERIFIED_FILE).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def read(path: Path | None = None) -> dict[str, Any] | None:
    target = path or VERIFIED_FILE
    return json.loads(target.read_text(encoding="utf-8")) if target.is_file() else None

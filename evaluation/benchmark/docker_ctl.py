"""Start and stop the benchmark containers with ``docker compose``. Docker mode only.

STATUS: written, not run in the environment where it was developed (Docker Desktop could not start
there). Every command is a fixed argument list (no shell, no user-supplied strings) against the one
compose file in ``evaluation/docker``. The containers are intentionally old, vulnerable images:
they bind to 127.0.0.1 only (a test checks the compose file) and ``down`` removes them.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

DOCKER_DIR = Path(__file__).resolve().parents[1] / "docker"
COMPOSE_FILE = DOCKER_DIR / "docker-compose.yml"
PROJECT_NAME = "threatdrishti-bench"


class DockerError(Exception):
    """Docker is missing, not running, or a compose command failed."""


@dataclass(frozen=True, slots=True)
class DockerStatus:
    available: bool
    reason: str


def _run(args: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        args, capture_output=True, text=True, timeout=timeout, check=False
    )


def docker_status() -> DockerStatus:
    """Is a Docker daemon reachable? Never raises."""
    exe = shutil.which("docker")
    if exe is None:
        return DockerStatus(False, "the docker command was not found on PATH")
    try:
        result = _run([exe, "info", "--format", "{{.ServerVersion}}"], timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:
        return DockerStatus(False, f"docker did not answer: {exc}")
    version = result.stdout.strip()
    # Docker Desktop can print "unable to start" and still exit 0, so insist on a version string.
    if result.returncode != 0 or not re.fullmatch(r"\d+(\.\d+)+\S*", version):
        detail = (result.stderr or result.stdout).strip().splitlines()
        return DockerStatus(
            False, detail[-1][:200] if detail else "the docker daemon is not running"
        )
    return DockerStatus(True, f"docker server {version}")


def _compose(*args: str, timeout: float = 600) -> subprocess.CompletedProcess[str]:
    exe = shutil.which("docker")
    if exe is None:
        raise DockerError("the docker command was not found on PATH")
    command = [exe, "compose", "-p", PROJECT_NAME, "-f", str(COMPOSE_FILE), *args]
    try:
        result = _run(command, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise DockerError(f"docker compose {args[0]} failed to run: {exc}") from exc
    if result.returncode != 0:
        tail = "\n".join((result.stderr or result.stdout).strip().splitlines()[-5:])
        raise DockerError(f"docker compose {args[0]} exited {result.returncode}: {tail}")
    return result


def up() -> None:
    """Pull (if needed) and start all five targets. The first run downloads the images."""
    _compose("up", "-d", timeout=1800)


def down() -> None:
    """Stop and remove the targets and their network."""
    _compose("down", "--remove-orphans", timeout=300)


def image_digests() -> dict[str, str]:
    """Service name -> ``repository:tag@digest`` of the running images (for the results file)."""
    result = _compose("images", "--format", "json", timeout=60)
    text = result.stdout.strip()
    try:
        rows = (
            json.loads(text)
            if text.startswith("[")
            else [json.loads(line) for line in text.splitlines() if line]
        )
    except ValueError as exc:
        raise DockerError(f"could not read `docker compose images` output: {exc}") from exc
    digests: dict[str, str] = {}
    for row in rows:
        service = str(row.get("ContainerName") or row.get("Service") or "")
        reference = f"{row.get('Repository', '?')}:{row.get('Tag', '?')}"
        image_id = str(row.get("ID") or "")
        digests[service] = f"{reference} ({image_id})"
    return digests

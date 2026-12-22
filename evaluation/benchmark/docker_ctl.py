"""Start and stop the benchmark containers with ``docker compose``. Docker mode only.

Every command is a fixed argument list (no shell, no user-supplied strings) against the one compose
file in ``evaluation/docker``. The containers are intentionally old, vulnerable images: they bind to
127.0.0.1 only (a test checks the compose file) and ``down`` removes them. This is the only harness
module allowed to start a process (a test enforces it); failures are turned into ``DockerError``s
whose ``kind`` and ``hint`` say, in plain words for a Windows user, what to do next.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

DOCKER_DIR = Path(__file__).resolve().parents[1] / "docker"
COMPOSE_FILE = DOCKER_DIR / "docker-compose.yml"
PROJECT_NAME = "threatdrishti-bench"
BACKPORT_PROFILE = (
    "backport"  # compose profile of the optional T6 service (never started by default)
)

# What a failure is about; the CLI maps each to a friendly message.
NOT_RUNNING = "not_running"
PULL_FAILED = "pull_failed"
PORT_BUSY = "port_busy"
UNHEALTHY = "unhealthy"
OTHER = "other"

Run = Callable[..., "subprocess.CompletedProcess[str]"]


class DockerError(Exception):
    """Docker is missing, not running, or a compose command failed."""

    def __init__(self, message: str, *, kind: str = OTHER, hint: str = "") -> None:
        super().__init__(message)
        self.kind = kind
        self.hint = hint


@dataclass(frozen=True, slots=True)
class DockerStatus:
    available: bool
    reason: str


def _run(args: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        args, capture_output=True, text=True, timeout=timeout, check=False
    )


def _docker() -> str:
    exe = shutil.which("docker")
    if exe is None:
        raise DockerError(
            "the docker command was not found on PATH",
            kind=NOT_RUNNING,
            hint="Install Docker Desktop and start it, then open a new Command Prompt.",
        )
    return exe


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


def classify(command: str, text: str) -> tuple[str, str]:
    """(kind, hint) for a failed docker command, from its error text."""
    low = text.lower()
    if any(
        s in low for s in ("port is already allocated", "address already in use", "only one usage")
    ):
        match = re.search(r"127\.0\.0\.1:(\d+)|bind for [^:]*:(\d+)|port (\d+)", text)
        port = next((g for g in (match.groups() if match else ()) if g), "one of 18081-18085")
        return PORT_BUSY, (
            f"Port {port} is already in use. Close what is using it, or run "
            "`docker compose -p threatdrishti-bench down` if an earlier benchmark is still running."
        )
    if any(
        s in low
        for s in ("cannot connect to the docker daemon", "error during connect", "pipe/docker")
    ):
        return (
            NOT_RUNNING,
            "Docker Desktop is not running. Start it, wait until it says it is running, and try again.",
        )
    if command == "pull" or "pull access denied" in low or "manifest unknown" in low:
        if any(s in low for s in ("manifest unknown", "not found", "no such manifest")):
            hint = (
                "An image tag does not exist on Docker Hub. Run scripts\\check_docker_tags.ps1 to see which, "
                "then fix the tag in evaluation\\docker\\docker-compose.yml, ground_truth.json and docs\\SPEC.md together."
            )
        elif any(s in low for s in ("toomanyrequests", "rate limit")):
            hint = "Docker Hub's pull limit was reached. Wait a while or run `docker login`, then try again."
        else:
            hint = "Docker could not download an image: check the internet connection (or a proxy/VPN), then try again."
        return PULL_FAILED, hint
    return OTHER, ""


def _compose(
    *args: str, timeout: float = 600, run: Run | None = None, profile: str | None = None
) -> subprocess.CompletedProcess[str]:
    exe = _docker()
    command = [exe, "compose", "-p", PROJECT_NAME, "-f", str(COMPOSE_FILE)]
    if profile:
        command += ["--profile", profile]
    command += list(args)
    try:
        result = (run or _run)(command, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise DockerError(
            f"docker compose {args[0]} took longer than {timeout:.0f}s",
            kind=PULL_FAILED if args[0] in ("pull", "up") else OTHER,
            hint="Slow download or a stuck Docker Desktop: restart Docker Desktop and try again.",
        ) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise DockerError(f"docker compose {args[0]} failed to run: {exc}") from exc
    if result.returncode != 0:
        text = (result.stderr or "") + "\n" + (result.stdout or "")
        kind, hint = classify(args[0], text)
        tail = "\n".join(text.strip().splitlines()[-5:])
        raise DockerError(
            f"docker compose {args[0]} exited {result.returncode}: {tail}", kind=kind, hint=hint
        )
    return result


def compose_images(path: Path = COMPOSE_FILE) -> dict[str, str]:
    """Service name -> image, read from the compose file (the one source of truth for the tags)."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {
        name: svc["image"]
        for name, svc in data["services"].items()
        if "build" not in svc  # a service built from a Dockerfile has no registry tag to check
    }


def build_bases(path: Path = COMPOSE_FILE) -> dict[str, str]:
    """Service -> base image (the ``FROM`` line) of every service built from a Dockerfile."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    bases: dict[str, str] = {}
    for name, svc in data["services"].items():
        if "build" not in svc:
            continue
        build = svc["build"]
        context = build if isinstance(build, str) else build.get("context", ".")
        dockerfile = (
            path.parent
            / context
            / ("Dockerfile" if isinstance(build, str) else build.get("dockerfile", "Dockerfile"))
        )
        for line in dockerfile.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0].upper() == "FROM":
                bases[name] = parts[1]
                break
    return bases


def pull(services: tuple[str, ...] = (), profile: str | None = None) -> None:
    """Download the images first, so a missing tag or no network is reported before anything starts."""
    _compose("pull", *services, timeout=1800, profile=profile)


def up(services: tuple[str, ...] = (), profile: str | None = None, build: bool = False) -> None:
    """Start the targets (all default ones, or the named ``services``); ``build`` builds T6 first."""
    extra = ("--build",) if build else ()
    _compose("up", "-d", *extra, *services, timeout=1800, profile=profile)


def down() -> None:
    """Stop and remove the targets and their network (the optional T6 service included)."""
    _compose("down", "--remove-orphans", timeout=300, profile=BACKPORT_PROFILE)


def container_states(profile: str | None = None) -> dict[str, dict[str, Any]]:
    """Service -> {state, health, exit_code} from ``docker compose ps -a``."""
    result = _compose("ps", "-a", "--format", "json", timeout=60, profile=profile)
    text = result.stdout.strip()
    try:
        rows = (
            json.loads(text)
            if text.startswith("[")
            else [json.loads(line) for line in text.splitlines() if line]
        )
    except ValueError as exc:
        raise DockerError(f"could not read `docker compose ps` output: {exc}") from exc
    return {
        str(row.get("Service")): {
            "state": str(row.get("State", "")),
            "health": str(row.get("Health", "")),
            "exit_code": row.get("ExitCode"),
        }
        for row in rows
    }


def log_tail(service: str, lines: int = 8, profile: str | None = None) -> str:
    """The last lines a container printed (for the 'did not become healthy' message)."""
    try:
        result = _compose(
            "logs", "--no-color", "--tail", str(lines), service, timeout=60, profile=profile
        )
    except DockerError:
        return ""
    return (result.stdout or result.stderr).strip()[-800:]


def image_digests(run: Run | None = None, profile: str | None = None) -> dict[str, str]:
    """Service -> ``repository:tag (image id; registry digest)`` of the running images."""
    result = _compose("images", "--format", "json", timeout=60, run=run, profile=profile)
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
        registry = repo_digest(reference, run=run)
        digests[service] = f"{reference} (id {image_id}; registry digest {registry or 'unknown'})"
    return digests


def repo_digest(reference: str, run: Run | None = None) -> str | None:
    """The registry digest (``sha256:...``) of a pulled image, or None when it has none."""
    try:
        result = (run or _run)(
            [_docker(), "image", "inspect", reference, "--format", "{{json .RepoDigests}}"],
            timeout=30,
        )
        digests = json.loads(result.stdout.strip() or "[]")
    except (OSError, subprocess.SubprocessError, ValueError, DockerError):
        return None
    for item in digests if isinstance(digests, list) else []:
        if isinstance(item, str) and "@sha256:" in item:
            return item.split("@", 1)[1]
    return None


# --------------------------------------------------------------------------- tag checking

NOT_FOUND = ("no such manifest", "manifest unknown", "not found", "no manifest")


@dataclass(frozen=True, slots=True)
class ManifestResult:
    image: str
    status: str  # "found" | "not_found" | "error"
    detail: str


def manifest_inspect(image: str, run: Run | None = None) -> ManifestResult:
    """``docker manifest inspect <image>``: does this tag exist in its registry? Read-only."""
    try:
        result = (run or _run)([_docker(), "manifest", "inspect", image], timeout=60)
    except subprocess.TimeoutExpired:
        return ManifestResult(image, "error", "the registry did not answer within 60 seconds")
    except (OSError, subprocess.SubprocessError, DockerError) as exc:
        return ManifestResult(image, "error", str(exc)[:200])
    if result.returncode == 0:
        return ManifestResult(image, "found", "manifest found")
    text = ((result.stderr or "") + (result.stdout or "")).strip()
    low = text.lower()
    last = text.splitlines()[-1][:200] if text else f"exit code {result.returncode}"
    if any(s in low for s in NOT_FOUND):
        return ManifestResult(image, "not_found", last)
    return ManifestResult(image, "error", last)

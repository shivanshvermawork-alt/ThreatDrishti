"""Run the benchmark containers for the length of a ``with`` block, with friendly failures.

Used by ``run_benchmark.py --source docker`` and ``capture_real.py``. Steps: Docker reachable, images
pulled (a missing tag or no network stops here, before anything starts), containers started, every
target answers on loopback within a timeout (otherwise the container's own state and last log lines
are reported), and finally the containers are removed again unless ``keep`` is set - also when
something failed or the user pressed Ctrl+C.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Iterator, Mapping
from typing import Any

from . import docker_ctl, telemetry_sim
from .docker_ctl import DockerError


def explain(error: DockerError) -> str:
    """The text printed for a failure: what happened, then what to do."""
    labels = {
        docker_ctl.NOT_RUNNING: "Docker is not running",
        docker_ctl.PULL_FAILED: "Docker could not download the images",
        docker_ctl.PORT_BUSY: "A port is already in use",
        docker_ctl.UNHEALTHY: "A container did not become healthy",
    }
    head = labels.get(error.kind, "Docker reported a problem")
    detail = str(error).strip()
    return f"{head}.\n  {detail}" + (f"\n  What to do: {error.hint}" if error.hint else "")


def wait_for_targets(
    ports: Mapping[str, int],
    *,
    timeout: float,
    log: Callable[[str], None],
    wait: Callable[..., Any] | None = None,
    profile: str | None = None,
) -> None:
    """Every target must answer (any HTTP status) within ``timeout`` seconds, else UNHEALTHY."""
    wait = wait or telemetry_sim.wait_until_ready
    for target, port in ports.items():
        url = f"http://127.0.0.1:{port}/"
        try:
            wait(url, seconds=timeout)
        except telemetry_sim.SimError as exc:
            service = target.lower()
            try:
                state = docker_ctl.container_states(profile).get(service, {})
            except DockerError:
                state = {}
            logs = docker_ctl.log_tail(service, profile=profile)
            raise DockerError(
                f"{target} ({service}) did not answer on {url} within {timeout:.0f}s: {exc}"
                + (f"\n  container state: {state}" if state else "")
                + (f"\n  last log lines:\n{logs}" if logs else ""),
                kind=docker_ctl.UNHEALTHY,
                hint="Run `docker compose -p threatdrishti-bench logs` for details; "
                "restart Docker Desktop if it keeps happening.",
            ) from exc
        log(f"{target}: answering on {url}")


@contextlib.contextmanager
def running_targets(
    ports: Mapping[str, int],
    *,
    keep: bool = False,
    timeout: float = 90.0,
    log: Callable[[str], None] = print,
    services: tuple[str, ...] = (),
    profile: str | None = None,
    build: bool = False,
) -> Iterator[dict[str, str]]:
    """Start the containers, wait until they answer, yield their image digests, then remove them."""
    status = docker_ctl.docker_status()
    if not status.available:
        raise DockerError(
            status.reason,
            kind=docker_ctl.NOT_RUNNING,
            hint="Start Docker Desktop, wait until it says it is running, and try again.",
        )
    log(
        f"{status.reason}; downloading the images if needed (the first run is a few hundred MB) ..."
    )
    started = False
    try:
        custom = bool(services or profile or build)
        if not build:  # a Dockerfile build downloads its own base image
            if custom:
                docker_ctl.pull(services, profile)
            else:
                docker_ctl.pull()
        log("images are present; starting the benchmark containers on 127.0.0.1 ...")
        started = True  # from here a partial start must be cleaned up too
        if custom:
            docker_ctl.up(services, profile, build)
        else:
            docker_ctl.up()
        wait_for_targets(ports, timeout=timeout, log=log, profile=profile)
        yield docker_ctl.image_digests(profile=profile) if profile else docker_ctl.image_digests()
    finally:
        if started and not keep:
            try:
                docker_ctl.down()
                log("benchmark containers stopped and removed")
            except DockerError as exc:
                log(f"warning: could not stop the containers: {exc}")
                log("  stop them yourself: docker compose -p threatdrishti-bench down")
        elif started:
            log("--keep-containers: the containers are still running; stop them with:")
            log("  docker compose -p threatdrishti-bench down")

"""Capture REAL telemetry from the local benchmark containers and compare it with the fixtures.

    python -m evaluation.capture_real --source docker       start the containers, one GET per container, stop them
    python -m evaluation.capture_real --diff-only           rewrite docs/FIXTURE_VS_REAL.md from the saved files

For each target one ``GET /`` on 127.0.0.1 is made after the container answers (the same stand-in
browser the benchmark uses: ``benchmark/telemetry_sim.py``, loopback only, no redirects, body cap).
The result is saved in the extension's telemetry format as ``evaluation/fixtures-real/<T>/telemetry.json``,
labelled "captured from local Docker container, real server response, <date>, image digest", and
``docs/FIXTURE_VS_REAL.md`` lists how the real responses differ from the hand-built synthetic fixtures.
Nothing here can reach a host other than loopback.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
for path in (HERE, REPO_ROOT / "backend"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from benchmark import docker_ctl, docker_session, fixture_diff, runner, telemetry_sim  # noqa: E402

REAL_DIR = HERE / "fixtures-real"
FIXTURES_DIR = HERE / "fixtures"
DOC = REPO_ROOT / "docs" / "FIXTURE_VS_REAL.md"
PORTS = runner.DOCKER_PORTS


def label_for(image: str, digest: str, day: str) -> str:
    return (
        f"captured from local Docker container, real server response, {day}, image {image}@{digest}"
    )


def digest_for(target: str, digests: dict[str, str]) -> str:
    """``sha256:...`` registry digest of this target's image (or its image id, or ``digest unknown``)."""
    for name, value in digests.items():
        if re.search(rf"[-_]{target.lower()}[-_]\d+$", name) or name == target.lower():
            for pattern in (r"registry digest (sha256:[0-9a-f]{64})", r"id (sha256:[0-9a-f]{64})"):
                match = re.search(pattern, value)
                if match:
                    return match.group(1)
    return "digest unknown"


def real_file(target: str, directory: Path = REAL_DIR) -> Path:
    return directory / target / "telemetry.json"


def save_capture(
    target: str,
    payload: dict[str, Any],
    raw_header_names: list[str],
    *,
    image: str,
    digest: str,
    day: str,
    directory: Path = REAL_DIR,
) -> Path:
    document = {
        "_fixture": {
            "synthetic": False,
            "label": label_for(image, digest, day),
            "source": "local Docker container (loopback), one GET /",
            "captured_on": day,
            "image": image,
            "image_digest": digest,
            "raw_header_names": raw_header_names,
        },
        "payload": payload,
    }
    file = real_file(target, directory)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return file


def capture(
    targets: Sequence[str], digests: dict[str, str], directory: Path = REAL_DIR
) -> list[str]:
    """One GET per container; returns the targets saved."""
    today = datetime.now(UTC).date().isoformat()
    images = {s.upper(): i for s, i in docker_ctl.compose_images().items()}
    saved: list[str] = []
    for target in targets:
        fetched = telemetry_sim.fetch(f"http://127.0.0.1:{PORTS[target]}/")
        payload = telemetry_sim.build_telemetry(fetched)
        save_capture(
            target,
            payload,
            [name for name, _ in fetched.headers],
            image=images[target],
            digest=digest_for(target, digests),
            day=today,
            directory=directory,
        )
        saved.append(target)
    return saved


def load_entries(
    targets: Sequence[str] = tuple(PORTS),
    real_dir: Path = REAL_DIR,
    fixtures_dir: Path = FIXTURES_DIR,
) -> tuple[list[dict[str, Any]], list[str]]:
    """(entries for the document, targets without a real capture)."""
    entries: list[dict[str, Any]] = []
    missing: list[str] = []
    for target in targets:
        real_path = real_file(target, real_dir)
        if not real_path.is_file():
            missing.append(target)
            continue
        real = json.loads(real_path.read_text(encoding="utf-8"))
        fixture = json.loads((fixtures_dir / target / "telemetry.json").read_text(encoding="utf-8"))
        entries.append(
            {
                "target": target,
                "image": real["_fixture"]["image"],
                "label": real["_fixture"]["label"],
                "real": real["payload"],
                "fixture": fixture["payload"],
                "raw_header_names": real["_fixture"].get("raw_header_names", []),
                "diff": fixture_diff.compare(fixture["payload"], real["payload"]),
            }
        )
    return entries, missing


def write_doc(doc: Path = DOC, real_dir: Path = REAL_DIR, fixtures_dir: Path = FIXTURES_DIR) -> int:
    entries, missing = load_entries(real_dir=real_dir, fixtures_dir=fixtures_dir)
    doc.write_text(
        fixture_diff.render_markdown(entries, note_missing=missing or None), encoding="utf-8"
    )
    return len(entries)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="capture_real", description=__doc__.split("\n\n")[0])
    parser.add_argument("--source", choices=["docker"], default=None)
    parser.add_argument(
        "--diff-only", action="store_true", help="only rewrite docs/FIXTURE_VS_REAL.md"
    )
    parser.add_argument("--targets", nargs="+", default=list(PORTS), metavar="T")
    parser.add_argument("--keep-containers", action="store_true")
    parser.add_argument("--ready-timeout", type=float, default=90.0, metavar="SECONDS")
    args = parser.parse_args(argv)
    if args.diff_only:
        count = write_doc()
        print(f"wrote {DOC.relative_to(REPO_ROOT)} from {count} saved capture(s)")
        return 0
    if args.source != "docker":
        parser.error("choose --source docker (or --diff-only)")
    unknown = [t for t in args.targets if t not in PORTS]
    if unknown:
        print(f"error: unknown target(s) {', '.join(unknown)}", file=sys.stderr)
        return 2
    try:
        with docker_session.running_targets(
            PORTS, keep=args.keep_containers, timeout=args.ready_timeout, log=print
        ) as digests:
            saved = capture(args.targets, digests)
    except docker_ctl.DockerError as exc:
        print(f"\nerror: {docker_session.explain(exc)}", file=sys.stderr)
        return 3
    except telemetry_sim.SimError as exc:
        print(f"\nerror: could not read a container: {exc}", file=sys.stderr)
        return 3
    count = write_doc()
    print(
        f"saved {', '.join(saved)} under evaluation/fixtures-real; wrote docs/FIXTURE_VS_REAL.md ({count} target(s))"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

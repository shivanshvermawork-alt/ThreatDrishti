"""T6: what does the pipeline report for a distribution-packaged Apache? (the back-port limitation)

    python -m evaluation.backport_check --source docker

Builds and starts the optional T6 container (Ubuntu's ``apache2`` package, compose profile
"backport", 127.0.0.1:18086 only), makes one ``GET /``, runs the pipeline on it (mock model unless
told otherwise) and writes ``evaluation/results/docker-t6/results.{json,md}``. T6 has NO asserted
ground truth: the CVEs that truly apply depend on the fixes the distribution back-ported, which must
be looked up in its security tracker. So every CVE reported is labelled "possible back-port false
positive, unverified", and no precision or recall is computed. Containers are always removed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
for path in (HERE, REPO_ROOT / "backend"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import capture_real  # noqa: E402
from benchmark import docker_ctl, docker_session, neutral, runner, telemetry_sim  # noqa: E402

TARGET = "T6"
PORT = 18086
PORTS = {TARGET: PORT}
GROUND_TRUTH_FILE = HERE / "docker" / "t6" / "ground_truth_t6.json"
OUT_DIR = runner.RESULTS_DIR / "docker-t6"
LABEL = "possible back-port false positive, unverified"
SCHEMA = 1


def ground_truth() -> dict[str, Any]:
    return json.loads(GROUND_TRUTH_FILE.read_text(encoding="utf-8"))


def build_results(
    run: runner.OneRun,
    telemetry: dict[str, Any],
    *,
    provider: str,
    digest: str,
    day: str,
    started_at: str,
) -> dict[str, Any]:
    """The results document for one T6 visit. Pure: no I/O."""
    truth = ground_truth()
    reported = [
        {
            "cve_id": cve_id,
            "severity": info["severity"],
            "technology": info["technology"],
            "version": info["version"],
            "label": LABEL,
        }
        for cve_id, info in sorted(run.surfaced.items())
    ]
    return {
        "schema": SCHEMA,
        "target": TARGET,
        "stamp": "T6 BACK-PORT PROBE: NO ASSERTED GROUND TRUTH. "
        + (
            "PIPELINE TEST, NOT A MEASUREMENT OF LLM BEHAVIOUR"
            if provider == "mock"
            else "live model run; findings are decided by the matcher and gate"
        ),
        "provider": provider,
        "captured_on": day,
        "started_at": started_at,
        "base_image": truth["base_image"],
        "image_digest": digest,
        "observed": {
            "server_header": telemetry.get("headers", {}).get("server"),
            "technologies": run.agent["technologies"],
            "status_code": telemetry.get("status_code"),
        },
        "ground_truth": {"status": truth["status"], "expected_cves": truth["expected_cves"]},
        "reported_cves": reported,
        "reported_count": len(reported),
        "not_measured": [
            "precision and recall (no ground truth exists until it is checked against the "
            "distribution's security tracker)",
            "how many of the reported CVEs are really fixed by back-ports",
        ],
        "agent": {k: run.agent[k] for k in ("status", "stop_reason", "rounds", "tool_calls")},
    }


def render_md(results: dict[str, Any]) -> str:
    obs = results["observed"]
    lines = [
        "# T6: distribution-packaged Apache (back-port probe)",
        "",
        f"**{results['stamp']}**",
        "",
        f"- Captured {results['captured_on']} from a local container built on `{results['base_image']}` "
        f"(image digest `{results['image_digest']}`), one `GET /` on loopback.",
        f"- Server header the passive observer saw: `{obs['server_header']}`; "
        "technologies read: "
        + (
            ", ".join(f"{t['id']} {t['version'] or '(no version)'}" for t in obs["technologies"])
            or "none"
        )
        + ".",
        f"- Ground truth: **{results['ground_truth']['status']}** (see `evaluation/docker/t6/ground_truth_t6.json`). "
        "Nothing is asserted from memory.",
        f"- CVEs reported by the pipeline: **{results['reported_count']}**, every one a "
        f"**{LABEL}**: the matcher compares the upstream version number with NVD's upstream ranges, and a "
        "distribution back-ports fixes without changing that number.",
        "",
    ]
    if results["reported_cves"]:
        lines += ["| CVE | Severity | Label |", "| --- | --- | --- |"]
        lines += [
            f"| {c['cve_id']} | {c['severity']} | {c['label']} |" for c in results["reported_cves"]
        ]
        lines.append("")
    lines += ["## Not measured", ""] + [f"- {item}" for item in results["not_measured"]]
    lines += [
        "",
        "## How to verify",
        "",
        "For each CVE above, open the distribution's security tracker for the `apache2` package of the "
        "release in the image and read the status for that release (fixed in which package version, or "
        "not affected). Only then can a CVE be called a true or false positive.",
        "",
    ]
    return "\n".join(lines)


def write_results(results: dict[str, Any], out_dir: Path = OUT_DIR) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    (out_dir / "results.md").write_text(render_md(results), encoding="utf-8")


def evaluate(telemetry: dict[str, Any], *, work_dir: Path | None = None) -> runner.OneRun:
    """Run the pipeline (mock model) on the captured telemetry with neutral recon fixtures."""
    with tempfile.TemporaryDirectory() as tmp:
        fixtures = Path(tmp)
        neutral.write(fixtures, TARGET, "localhost")
        config = runner.RunConfig(
            source="docker",
            provider="mock",
            targets=[TARGET],
            fixtures_dir=fixtures,
            adversarial=False,
            baseline=False,
            log=lambda _m: None,
        )
        if work_dir is not None:
            config.work_dir = work_dir
        engine = runner.prepare_database(
            config, runner.snapshot_fingerprint(config.snapshot_dir)["fingerprint"]
        )
        return asyncio.run(
            runner.run_one(engine, config, TARGET, telemetry, dict(runner.DOCKER_SCOPE), 0)
        )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="backport_check", description=__doc__.split("\n\n")[0])
    parser.add_argument("--source", choices=["docker"], required=True)
    parser.add_argument("--keep-containers", action="store_true")
    parser.add_argument("--ready-timeout", type=float, default=120.0, metavar="SECONDS")
    args = parser.parse_args(argv)
    started = datetime.now(UTC)
    try:
        with docker_session.running_targets(
            PORTS,
            keep=args.keep_containers,
            timeout=args.ready_timeout,
            log=print,
            services=("t6",),
            profile=docker_ctl.BACKPORT_PROFILE,
            build=True,
        ) as digests:
            fetched = telemetry_sim.fetch(f"http://127.0.0.1:{PORT}/")
            telemetry = telemetry_sim.build_telemetry(fetched)
            digest = capture_real.digest_for(TARGET, digests)
            day = started.date().isoformat()
            capture_real.save_capture(
                TARGET,
                telemetry,
                [name for name, _ in fetched.headers],
                image=f"{ground_truth()['base_image']} + apache2 (distribution package)",
                digest=digest,
                day=day,
            )
            run = evaluate(telemetry)
    except docker_ctl.DockerError as exc:
        print(f"\nerror: {docker_session.explain(exc)}", file=sys.stderr)
        return 3
    except (telemetry_sim.SimError, runner.BenchmarkError) as exc:
        print(f"\nerror: {exc}", file=sys.stderr)
        return 3
    results = build_results(
        run,
        telemetry,
        provider="mock",
        digest=digest,
        day=day,
        started_at=started.isoformat(timespec="seconds"),
    )
    write_results(results)
    print(f"T6: {results['reported_count']} CVE(s) reported, all '{LABEL}'; results in {OUT_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

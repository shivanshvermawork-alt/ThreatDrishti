"""Benchmark entry point.

    python evaluation\\run_benchmark.py                               fixtures + mock provider (offline)
    python evaluation\\run_benchmark.py --repeat 2                    also checks determinism
    python evaluation\\run_benchmark.py --source docker               starts the containers (needs Docker)
    python evaluation\\run_benchmark.py docs                          refresh docs/RESULTS.md and the
                                                                     generated blocks from the results file

Results go to ``evaluation\\results\\<source>-<provider>\\`` (``results.json``, ``results.md`` and one
findings file per target). The runner never reads ``.env`` for the mock provider, never touches the
developer's database, and never calls a live model unless ``--allow-live-llm`` is given.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
for path in (HERE, REPO_ROOT / "backend"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from benchmark import docker_ctl, report, runner  # noqa: E402

DOC_TARGETS = {
    "results-md": REPO_ROOT / "docs" / "RESULTS.md",
    "spec": REPO_ROOT / "docs" / "SPEC.md",
    "readme": HERE / "README.md",
}
DEFAULT_RESULTS = runner.RESULTS_DIR / "fixture-mock" / "results.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="run_benchmark.py", description=__doc__.split("\n\n")[0])
    parser.add_argument("command", nargs="?", choices=["run", "docs"], default="run")
    parser.add_argument("--source", choices=["fixture", "docker"], default="fixture")
    parser.add_argument("--provider", choices=["mock", "gemini"], default="mock")
    parser.add_argument(
        "--allow-live-llm",
        action="store_true",
        help="permit a provider that calls a real model API",
    )
    parser.add_argument("--targets", nargs="+", default=["T1", "T2", "T3", "T4", "T5"], metavar="T")
    parser.add_argument(
        "--compare",
        action="store_true",
        help="grounded vs unguarded comparison (the unguarded arm needs --provider gemini --allow-live-llm)",
    )
    parser.add_argument(
        "--min-interval",
        type=float,
        default=None,
        metavar="SECONDS",
        help="minimum seconds between live model calls (default GEMINI_MIN_INTERVAL, 4)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="skip targets already completed in the existing results folder",
    )
    parser.add_argument(
        "--no-baseline", action="store_true", help="skip the no-tools, no-gate baseline"
    )
    parser.add_argument(
        "--no-adversarial", action="store_true", help="skip the adversarial safety suite"
    )
    parser.add_argument(
        "--repeat", type=int, default=1, help="runs per target; 2 or more also checks determinism"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="results directory (default evaluation/results/<source>-<provider>)",
    )
    parser.add_argument(
        "--keep-containers", action="store_true", help="docker source: leave the containers running"
    )
    parser.add_argument(
        "--results", type=Path, default=DEFAULT_RESULTS, help="docs: the results file to render"
    )
    return parser


def write_results(results: dict, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    findings_dir = out_dir / "findings"
    findings_dir.mkdir(exist_ok=True)
    for target, entry in results["targets"].items():
        (findings_dir / f"{target}.json").write_text(
            json.dumps({"target": target, "surfaced": entry["surfaced"]}, indent=2) + "\n",
            encoding="utf-8",
        )
    relative = out_dir.relative_to(REPO_ROOT) if out_dir.is_relative_to(REPO_ROOT) else out_dir
    (out_dir / "results.md").write_text(
        report.render_results_md(results, results_path=f"{relative.as_posix()}/results.json"),
        encoding="utf-8",
    )


def command_run(args: argparse.Namespace) -> int:
    config = runner.RunConfig(
        source=args.source,
        provider=args.provider,
        targets=args.targets,
        repeat=max(1, args.repeat),
        allow_live_llm=args.allow_live_llm,
        baseline=not args.no_baseline,
        compare=args.compare,
        adversarial=not args.no_adversarial,
        min_interval=args.min_interval,
    )
    out_dir = args.out or runner.RESULTS_DIR / f"{args.source}-{args.provider}"
    config.on_progress = lambda partial: write_results(partial, out_dir)  # after every target
    if args.resume:
        earlier = out_dir / "results.json"
        if earlier.is_file():
            config.resume_from = json.loads(earlier.read_text(encoding="utf-8"))
            print(f"resuming from {earlier}")
        else:
            print(f"--resume: no earlier results at {earlier}; starting from the beginning")
    started_containers = False
    try:
        if args.source == "docker":
            status = docker_ctl.docker_status()
            if not status.available:
                print(f"Docker is not available: {status.reason}", file=sys.stderr)
                print(
                    "Nothing was started. Use the default --source fixture, or start Docker Desktop.",
                    file=sys.stderr,
                )
                return 3
            print(f"{status.reason}; starting the benchmark containers on 127.0.0.1 ...")
            docker_ctl.up()
            started_containers = True
        results = runner.run_sync(config)
        if args.source == "docker":
            results["docker"] = {"images": docker_ctl.image_digests()}
    except (runner.BenchmarkError, docker_ctl.DockerError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        if started_containers and not args.keep_containers:
            try:
                docker_ctl.down()
                print("benchmark containers stopped and removed")
            except docker_ctl.DockerError as exc:
                print(f"warning: could not stop the containers: {exc}", file=sys.stderr)

    write_results(results, out_dir)
    if results.get("comparison") and not results["run"]["failed_targets"]:
        (runner.RESULTS_DIR / "comparison-latest.json").write_text(
            json.dumps(results["comparison"], indent=2) + chr(10), encoding="utf-8"
        )
    agg = results["aggregate"]
    print(
        f"\nmicro precision {report.fmt_ratio(agg['precision'])}  recall {report.fmt_ratio(agg['recall'])}  "
        f"F1 {report.fmt_ratio(agg['f1'])}  hallucinated ids shown: {agg['hallucinated_cve_ids_shown']}"
    )
    print(f"results written to {out_dir}")
    return print_summary(results["run"])


def print_summary(run: dict) -> int:
    """Which targets completed, which were resumed, which failed; non-zero when any failed."""
    failed = run["failed_targets"]
    print(
        f"\ntargets completed: {len(run['completed_targets'])} of {len(run['targets'])}"
        + (
            f" ({len(run['resumed_targets'])} carried over by --resume)"
            if run["resumed_targets"]
            else ""
        )
    )
    for target in run["targets"]:
        if target in failed:
            print(f"  {target}: failed: {failed[target]}")
        elif target in run["resumed_targets"]:
            print(f"  {target}: completed (earlier run)")
        else:
            print(f"  {target}: completed")
    if failed:
        print(
            "Failed targets are not scored and not counted as hallucinations; run again with --resume."
        )
        return 1
    return 0


def command_docs(args: argparse.Namespace) -> int:
    if not args.results.is_file():
        print(f"error: no results file at {args.results}; run the benchmark first", file=sys.stderr)
        return 2
    results = report.load_results(args.results)
    relative = (
        args.results.relative_to(REPO_ROOT).as_posix()
        if args.results.is_relative_to(REPO_ROOT)
        else str(args.results)
    )
    DOC_TARGETS["results-md"].write_text(
        report.render_results_md(results, results_path=relative), encoding="utf-8"
    )
    block = report.render_spec_block(results)
    for key in ("spec", "readme"):
        report.update_file_block(DOC_TARGETS[key], "benchmark-results", block)
    print(f"updated docs/RESULTS.md and the generated blocks from {relative}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return command_docs(args) if args.command == "docs" else command_run(args)


if __name__ == "__main__":
    sys.exit(main())

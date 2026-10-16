"""Benchmark entry point.

    python evaluation\\run_benchmark.py                               fixtures + mock provider (offline)
    python evaluation\\run_benchmark.py --repeat 2                    also checks determinism
    python evaluation\\run_benchmark.py --source docker               starts the containers (needs Docker)
    python evaluation\\run_benchmark.py docs                          refresh docs/RESULTS.md and the
                                                                     generated blocks from the results file
    python evaluation\\run_benchmark.py latest --from-results <results.json>  rebuild comparison-latest.json from a results file (no model call)
    python evaluation\\run_benchmark.py check-tags                    do the image tags in the compose file exist?
                                                                     (writes evaluation/docker/verified_tags.json)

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

from benchmark import compare, docker_ctl, docker_session, docker_tags, report, runner  # noqa: E402

DOC_TARGETS = {
    "results-md": REPO_ROOT / "docs" / "RESULTS.md",
    "spec": REPO_ROOT / "docs" / "SPEC.md",
    "readme": HERE / "README.md",
}
DEFAULT_RESULTS = runner.RESULTS_DIR / "fixture-mock" / "results.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="run_benchmark.py", description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "command", nargs="?", choices=["run", "docs", "check-tags", "latest"], default="run"
    )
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
        "--ready-timeout",
        type=float,
        default=90.0,
        metavar="SECONDS",
        help="docker source: how long each container may take to answer (default 90)",
    )
    parser.add_argument(
        "--results", type=Path, default=DEFAULT_RESULTS, help="docs: the results file to render"
    )
    parser.add_argument(
        "--from-results",
        type=Path,
        default=None,
        help="latest: the results file (with a comparison) that comparison-latest.json is built from",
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


LATEST = runner.RESULTS_DIR / "comparison-latest.json"


def update_latest(
    results: dict,
    out_dir: Path,
    latest: Path = LATEST,
    results_dir: Path = runner.RESULTS_DIR,
    root: Path = REPO_ROOT,
) -> str:
    """Write ``comparison-latest.json`` from one named results file, recording that source.

    The file is the comparison block plus a ``source`` block (results file, provider, model, repeat
    count, label: PIPELINE TEST for mock, LIVE ... for a real model). A pipeline-test (mock)
    comparison never replaces a measured (live) one, and a run written outside ``evaluation/results``
    never becomes the latest.
    """
    comparison = results["comparison"]
    source = out_dir / "results.json"
    if not source.resolve().is_relative_to(results_dir.resolve()):
        return "comparison-latest.json not updated: this run was written outside evaluation/results"
    if latest.is_file():
        try:
            current = json.loads(latest.read_text(encoding="utf-8"))
        except ValueError:
            current = {}
        if current.get("status") == "measured" and comparison["status"] != "measured":
            return (
                "comparison-latest.json kept: it holds a measured (live) comparison and this one is a "
                "pipeline test; delete the file first to replace it"
            )
    declared = compare.declare(
        comparison, results.get("run"), source.resolve().relative_to(root.resolve()).as_posix()
    )
    latest.write_text(json.dumps(declared, indent=2) + chr(10), encoding="utf-8")
    return f"comparison-latest.json updated (source: {declared['source']['results_file']})"


def write_latest_from(
    results_file: Path,
    latest: Path = LATEST,
    results_dir: Path = runner.RESULTS_DIR,
    root: Path = REPO_ROOT,
) -> str:
    """Regenerate ``comparison-latest.json`` from an existing results file. No model is called.

    This is the explicit way to choose which run the card and the report show (live or mock); unlike
    ``update_latest`` it does not protect a measured file from a mock source.
    """
    if not results_file.is_file():
        raise runner.BenchmarkError(f"no results file at {results_file}")
    if not results_file.resolve().is_relative_to(results_dir.resolve()):
        raise runner.BenchmarkError("the results file must be inside evaluation/results")
    results = json.loads(results_file.read_text(encoding="utf-8"))
    if not results.get("comparison"):
        raise runner.BenchmarkError(
            f"{results_file} has no comparison (it was not run with --compare)"
        )
    declared = compare.declare(
        results["comparison"],
        results.get("run"),
        results_file.resolve().relative_to(root.resolve()).as_posix(),
    )
    latest.write_text(json.dumps(declared, indent=2) + chr(10), encoding="utf-8")
    return f"comparison-latest.json regenerated from {declared['source']['results_file']}"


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
    try:
        if args.source == "docker":
            with docker_session.running_targets(
                runner.DOCKER_PORTS,
                keep=args.keep_containers,
                timeout=args.ready_timeout,
                log=print,
            ) as digests:
                results = runner.run_sync(config)
                results["docker"] = {"images": digests}
        else:
            results = runner.run_sync(config)
    except docker_ctl.DockerError as exc:
        print(f"\nerror: {docker_session.explain(exc)}", file=sys.stderr)
        print(
            "Nothing was left running by this command (unless --keep-containers).", file=sys.stderr
        )
        return 3
    except runner.BenchmarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    write_results(results, out_dir)
    if results.get("comparison") and not results["run"]["failed_targets"]:
        print(update_latest(results, out_dir))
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
    docker_file = (
        args.results.parent.parent / f"docker-{results['run']['provider']}" / "results.json"
    )
    docker = report.load_results(docker_file) if docker_file.is_file() else None
    docker_relative = (
        docker_file.relative_to(REPO_ROOT).as_posix()
        if docker_file.is_relative_to(REPO_ROOT)
        else str(docker_file)
    )
    DOC_TARGETS["results-md"].write_text(
        report.render_results_md(
            results, results_path=relative, docker=docker, docker_path=docker_relative
        ),
        encoding="utf-8",
    )
    block = report.render_spec_block(results)
    for key in ("spec", "readme"):
        report.update_file_block(DOC_TARGETS[key], "benchmark-results", block)
    print(f"updated docs/RESULTS.md and the generated blocks from {relative}")
    return 0


def command_check_tags(_args: argparse.Namespace) -> int:
    status = docker_ctl.docker_status()
    if not status.available:
        print(f"error: Docker is not running: {status.reason}", file=sys.stderr)
        print("What to do: start Docker Desktop and run this again.", file=sys.stderr)
        return 3
    document = docker_tags.check()
    docker_tags.write(document)
    print(docker_tags.render_table(document))
    target = docker_tags.VERIFIED_FILE
    shown = target.relative_to(REPO_ROOT) if target.is_relative_to(REPO_ROOT) else target
    print(f"\nwritten to {shown}")
    return 0 if document["all_found"] else 1


def command_latest(args: argparse.Namespace) -> int:
    if args.from_results is None:
        print("error: latest needs --from-results <path to a results.json>", file=sys.stderr)
        return 2
    try:
        print(write_latest_from(args.from_results))
    except runner.BenchmarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "docs":
        return command_docs(args)
    if args.command == "check-tags":
        return command_check_tags(args)
    if args.command == "latest":
        return command_latest(args)
    return command_run(args)


if __name__ == "__main__":
    sys.exit(main())

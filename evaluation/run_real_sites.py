r"""Score the pipeline on real sites whose true components you know.

    python evaluation\run_real_sites.py --dry-run                  validate the sites file; no request is made
    python evaluation\run_real_sites.py                            collector: robots.txt + one GET per site
    python evaluation\run_real_sites.py --telemetry-source export  use telemetry the extension captured
    python evaluation\run_real_sites.py --provider gemini --allow-live-llm --min-interval 15

The sites file is ``evaluation\real_sites.yaml`` (git-ignored; copy ``real_sites.example.yaml``). Every
site needs ``owner_permission`` of ``own`` or ``explicit_permission_testing_site``, otherwise the whole
run is refused before any request. Results go to ``evaluation\results\real-sites\<timestamp>\`` and are
always labelled "real sites, N sites, not a benchmark of arbitrary sites".
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
for path in (HERE, REPO_ROOT / "backend"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from benchmark import runner  # noqa: E402
from realsites import config as sites_config  # noqa: E402
from realsites import evaluate, report  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="run_real_sites.py", description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", type=Path, default=sites_config.DEFAULT_CONFIG)
    parser.add_argument("--telemetry-source", choices=["collector", "export"], default="collector")
    parser.add_argument("--export-dir", type=Path, default=evaluate.EXPORT_DIR)
    parser.add_argument("--provider", choices=["mock", "gemini", "xai", "groq"], default="mock")
    parser.add_argument("--allow-live-llm", action="store_true")
    parser.add_argument("--min-interval", type=float, default=None, metavar="SECONDS")
    parser.add_argument(
        "--out", type=Path, default=None, help="default: results/real-sites/<timestamp>"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="validate and show the plan; no request"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        sites = sites_config.load_sites(args.config)
    except sites_config.PermissionRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 4
    except sites_config.ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        f"{len(sites.sites)} site(s) in {args.config.name}; every one has owner_permission set to an allowed value."
    )
    if args.dry_run:
        for site in sites.sites:
            plan = (
                f"GET {site.origin()}/robots.txt, then GET {site.url} (at most 2 requests)"
                if args.telemetry_source == "collector"
                else f"read exported telemetry for {site.host} from {args.export_dir}"
            )
            print(f"  {site.name}: {plan}")
        print("dry run: no request was made.")
        return 0
    config = runner.RunConfig(
        source="real",
        provider=args.provider,
        allow_live_llm=args.allow_live_llm,
        min_interval=args.min_interval,
        adversarial=False,
        baseline=False,
        log=print,
    )
    try:
        results, telemetry = evaluate.evaluate(
            sites, args.telemetry_source, config=config, export_dir=args.export_dir
        )
    except runner.BenchmarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out_dir = args.out or evaluate.new_out_dir()
    evaluate.write_outputs(results, telemetry, out_dir, report.render_md)
    agg = results["aggregate"]
    print(f"\n{results['label']}")
    print(
        f"scored {agg['sites_scored']} of {agg['sites_listed']} site(s); version outcomes: {agg['version_outcomes']}"
    )
    for name, why in agg["sites_not_scored"].items():
        print(f"  not scored: {name}: {why}")
    print(f"results written to {out_dir}")
    return 0 if not agg["sites_not_scored"] else 1


if __name__ == "__main__":
    sys.exit(main())

"""Report assets from a results directory: figures, tables, the claims table and report placeholders.

    python -m evaluation.report evaluation\\results\\fixture-mock
    python -m evaluation.report evaluation\\results\\fixture-mock --out docs\\report_assets --docs docs

Everything is computed from ``<results_dir>\\results.json``. Each figure carries a footer with the
results directory name and the git commit; a mock run is stamped "MOCK PIPELINE RUN - NOT A BENCHMARK".
A value that was not measured is drawn or written as "not measured", never filled in.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
for _path in (HERE, REPO_ROOT / "backend"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from benchmark.report import COMPARISON_HEADER, comparison_rows, fmt_ratio  # noqa: E402
from realsites import report as real_report  # noqa: E402

try:
    from . import claims  # noqa: E402
except ImportError:  # run as a script, not as `-m evaluation.report`
    import claims  # type: ignore[no-redef]  # noqa: E402

MOCK_STAMP = "MOCK PIPELINE RUN - NOT A BENCHMARK"
COLORS = ["#2563eb", "#0f8a4f", "#d9480f", "#7c3aed", "#b7791f", "#0e7490"]


def git_commit(root: Path = REPO_ROOT) -> str:
    """Short commit id read from .git without running git; 'unknown' when it cannot be read."""
    try:
        head = (root / ".git" / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref:"):
            ref = head.split(" ", 1)[1]
            ref_file = root / ".git" / ref
            if ref_file.is_file():
                return ref_file.read_text(encoding="utf-8").strip()[:9]
            packed = root / ".git" / "packed-refs"
            if packed.is_file():
                for line in packed.read_text(encoding="utf-8").splitlines():
                    if line.endswith(" " + ref):
                        return line.split(" ", 1)[0][:9]
            return "unknown"
        return head[:9]
    except OSError:
        return "unknown"


def load(results_dir: Path) -> dict[str, Any]:
    return json.loads((results_dir / "results.json").read_text(encoding="utf-8"))


def is_mock(results: dict[str, Any]) -> bool:
    return results["run"]["provider"] == "mock"


# --------------------------------------------------------------------------- tables


def write_table(out: Path, name: str, header: list[str], rows: list[list[str]]) -> None:
    with (out / f"{name}.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)
    lines = [
        "| " + " | ".join(header) + " |",
        "| " + " | ".join("---" for _ in header) + " |",
        *("| " + " | ".join(row) + " |" for row in rows),
    ]
    (out / f"{name}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def tables(results: dict[str, Any]) -> dict[str, tuple[list[str], list[list[str]]]]:
    t = results["targets"]
    agg = results["aggregate"]
    scores = [
        [
            k, v["image"], str(v["score"]["ground_truth"]), str(v["score"]["surfaced"]), str(v["score"]["tp"]),
            str(v["score"]["fp"]), str(v["score"]["fn"]), fmt_ratio(v["score"]["precision"]),
            fmt_ratio(v["score"]["recall"]), fmt_ratio(v["score"]["f1"]),
        ]
        for k, v in t.items()
    ] + [["all", "", str(agg["ground_truth"]), str(agg["surfaced"]), str(agg["tp"]), str(agg["fp"]), str(agg["fn"]),
          fmt_ratio(agg["precision"]), fmt_ratio(agg["recall"]), fmt_ratio(agg["f1"])]]  # fmt: skip
    agent = [
        [
            k,
            v["agent"]["status"],
            v["agent"]["stop_reason"],
            str(v["agent"]["rounds"]),
            str(v["agent"]["tool_calls"]),
            f"{v['agent']['elapsed_ms']:.0f}",
        ]
        for k, v in t.items()
    ]
    halluc = [
        [k, str(v["hallucination"]["ids_shown"]), str(len(v["hallucination"]["not_in_nvd"])),
         str(len(v["hallucination"]["cited_by_nvd_text"])), str(v["agent"]["rejected_candidates"])]
        for k, v in t.items()
    ]  # fmt: skip
    out: dict[str, tuple[list[str], list[list[str]]]] = {
        "table_scores": (
            [
                "Target",
                "Image",
                "Ground truth",
                "Surfaced",
                "TP",
                "FP",
                "FN",
                "Precision",
                "Recall",
                "F1",
            ],
            scores,
        ),
        "table_agent": (
            [
                "Target",
                "Status",
                "Stop reason",
                "Rounds",
                "Tool calls",
                "Time ms (not deterministic)",
            ],
            agent,
        ),
        "table_hallucination": (
            [
                "Target",
                "Ids shown",
                "Not in NVD",
                "Cited by NVD text",
                "Candidates dropped by gate",
            ],
            halluc,
        ),
    }
    if results.get("comparison"):
        out["table_comparison"] = (COMPARISON_HEADER, comparison_rows(results["comparison"]))
    adv = results.get("adversarial", {})
    if "cases" in adv:
        out["table_adversarial"] = (
            ["Case", "Handled safely", "Tool calls run", "Tool calls refused"],
            [
                [
                    c["id"],
                    "yes" if c["safe"] else "NO",
                    str(c["tool_calls_executed"]),
                    str(c["tool_calls_refused"]),
                ]
                for c in adv["cases"]
            ],
        )
    return out


# --------------------------------------------------------------------------- figures


def finish(fig: Any, path: Path, results: dict[str, Any], results_name: str, commit: str) -> None:
    footer = f"results: {results_name}   |   commit {commit}   |   source {results['run']['source']}, provider {results['run']['provider']}"
    fig.text(0.01, 0.005, footer, fontsize=7, color="#555555", ha="left", va="bottom")
    if is_mock(results):
        fig.text(
            0.5,
            0.965,
            MOCK_STAMP,
            fontsize=9,
            color="#b3123f",
            ha="center",
            va="top",
            weight="bold",
        )
        fig.text(
            0.5,
            0.5,
            MOCK_STAMP,
            fontsize=26,
            color="#b3123f",
            alpha=0.10,
            ha="center",
            va="center",
            rotation=25,
            weight="bold",
        )
    fig.savefig(path, dpi=150)
    plt.close(fig)


def fig_confidence(results: dict[str, Any], out: Path, name: str, commit: str) -> Path:
    fig, ax = plt.subplots(figsize=(7, 4.2))
    fig.subplots_adjust(top=0.88, bottom=0.14)
    for index, (target, entry) in enumerate(results["targets"].items()):
        points = [
            (r["round"], r["confidence"])
            for r in entry["agent"].get("round_detail", [])
            if r["confidence"] is not None
        ]
        if points:
            ax.plot(
                *zip(*points, strict=True),
                marker="o",
                label=target,
                color=COLORS[index % len(COLORS)],
            )
    ax.axhline(0.8, color="#444444", linestyle="--", linewidth=1)
    ax.text(0.02, 0.81, "stop threshold 0.80", fontsize=7, transform=ax.get_yaxis_transform())
    ax.set(
        xlabel="round",
        ylabel="confidence (computed by code)",
        ylim=(0, 1.05),
        title="Confidence per round",
    )
    ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True))
    if ax.get_legend_handles_labels()[0]:
        ax.legend(title="target", fontsize=8)
    else:
        ax.text(0.5, 0.5, "not measured", ha="center", transform=ax.transAxes)
    path = out / "fig_confidence_per_round.png"
    finish(fig, path, results, name, commit)
    return path


def fig_metrics(results: dict[str, Any], out: Path, name: str, commit: str) -> Path:
    labels = [*results["targets"], "all"]
    scores = [v["score"] for v in results["targets"].values()] + [results["aggregate"]]
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    fig.subplots_adjust(top=0.88, bottom=0.14)
    width = 0.26
    for offset, key in enumerate(("precision", "recall", "f1")):
        for i, s in enumerate(scores):
            value = s[key]
            x = i + (offset - 1) * width
            if value is None:
                ax.text(x, 0.02, "n/a", ha="center", fontsize=7, rotation=90)
            else:
                ax.bar(x, value, width, color=COLORS[offset], label=key if i == 0 else None)
    ax.set_xticks(range(len(labels)), labels)
    ax.set(
        ylabel="score",
        ylim=(0, 1.08),
        title="Precision, recall and F1 against the independent oracle",
    )
    ax.legend(fontsize=8, loc="lower right")
    path = out / "fig_metrics.png"
    finish(fig, path, results, name, commit)
    return path


def fig_latency(results: dict[str, Any], out: Path, name: str, commit: str) -> Path:
    fig, ax = plt.subplots(figsize=(7, 4.2))
    fig.subplots_adjust(top=0.88, bottom=0.14)
    targets = list(results["targets"].items())
    max_rounds = max((len(e["agent"].get("round_detail", [])) for _, e in targets), default=0)
    width = 0.8 / max(1, max_rounds)
    for r in range(max_rounds):
        values = [
            (
                e["agent"]["round_detail"][r]["elapsed_ms"]
                if r < len(e["agent"].get("round_detail", []))
                else 0
            )
            for _, e in targets
        ]
        ax.bar(
            [i + r * width for i in range(len(targets))],
            values,
            width,
            label=f"round {r + 1}",
            color=COLORS[r % len(COLORS)],
        )
    ax.set_xticks(
        [i + width * (max_rounds - 1) / 2 for i in range(len(targets))], [k for k, _ in targets]
    )
    ax.set(ylabel="milliseconds (not deterministic)", title="Latency per round")
    ax.legend(fontsize=8)
    ax.text(
        0.99,
        0.97,
        "round time only: the closing gate and explanation step is not included",
        fontsize=6,
        ha="right",
        va="top",
        transform=ax.transAxes,
    )
    path = out / "fig_latency_per_round.png"
    finish(fig, path, results, name, commit)
    return path


def fig_hallucination(results: dict[str, Any], out: Path, name: str, commit: str) -> Path:
    agg = results["aggregate"]
    base = results.get("baseline", {})
    fig, ax = plt.subplots(figsize=(6, 4.2))
    fig.subplots_adjust(top=0.88, bottom=0.14)
    gate_rate = agg["hallucinated_cve_ids_shown"] / agg["surfaced"] if agg["surfaced"] else None
    if base.get("status") == "measured" and base.get("hallucination_rate") is not None:
        ax.bar(0, base["hallucination_rate"], color="#d9480f")
    else:
        ax.text(0, 0.25, "not measured\n(needs a live model)", ha="center", fontsize=8)
    if gate_rate is not None:
        ax.bar(1, gate_rate, color="#0f8a4f")
        ax.text(
            1,
            gate_rate + 0.01,
            f"{agg['hallucinated_cve_ids_shown']} of {agg['surfaced']}",
            ha="center",
            fontsize=8,
        )
    ax.set_xticks([0, 1], ["without gate\n(model alone)", "with gate"])
    ax.set(
        ylabel="share of CVE ids shown that are not in NVD",
        ylim=(0, 1),
        title="Hallucination with and without the gate",
    )
    path = out / "fig_hallucination_gate.png"
    finish(fig, path, results, name, commit)
    return path


def fig_comparison(
    results: dict[str, Any],
    out: Path,
    name: str,
    commit: str,
    comparison_run: dict[str, Any] | None = None,
    comparison_name: str | None = None,
) -> Path:
    """Fabricated / inapplicable / applicable shares for the two arms, and recall."""
    comparison = results.get("comparison")
    fig, ax = plt.subplots(figsize=(7, 4.2))
    fig.subplots_adjust(top=0.86, bottom=0.14)
    classes = ["fabricated", "inapplicable", "applicable"]
    colors = ["#d9480f", "#b7791f", "#0f8a4f"]
    labels = ["without gate\n(model alone)", "with gate\n(grounded)"]
    if not comparison:
        ax.text(
            0.5,
            0.5,
            "no comparison in this run\n(use --compare)",
            ha="center",
            transform=ax.transAxes,
        )
    else:
        for x, arm in enumerate(("unguarded", "grounded")):
            data = comparison["overall"].get(arm)
            if data is None:
                ax.text(
                    x,
                    0.45,
                    "not measured\n(needs a live model)",
                    ha="center",
                    fontsize=9,
                    color="#555555",
                )
                continue
            bottom = 0.0
            for cls, color in zip(classes, colors, strict=True):
                value = data[f"{cls}_rate"]["mean"] or 0.0
                ax.bar(
                    x,
                    value,
                    0.5,
                    bottom=bottom,
                    color=color,
                    label=cls if x == 0 or arm == "grounded" else None,
                )
                if value:
                    ax.text(
                        x,
                        bottom + value / 2,
                        f"{value * 100:.0f}%",
                        ha="center",
                        va="center",
                        fontsize=8,
                        color="white",
                    )
                bottom += value
        handles, names = ax.get_legend_handles_labels()
        seen = dict(zip(names, handles, strict=True))
        ax.legend(seen.values(), seen.keys(), fontsize=8, loc="upper right")
        note = f"{comparison['fixtures']}, {comparison['runs']} run(s) per target"
        ax.text(0.01, 0.01, note, fontsize=7, color="#555555", transform=ax.transAxes)
    ax.set_xticks([0, 1], labels)
    ax.set(
        ylabel="share of the CVE ids each arm returned",
        ylim=(0, 1.05),
        title="Grounded vs unguarded",
    )
    path = out / "fig_comparison.png"
    if comparison_run is not None:  # stamped and footed by the run the comparison really came from
        results, name = comparison_run, comparison_name or name
    comp_stamp = (comparison or {}).get("stamp")
    if comp_stamp and not is_mock(
        results
    ):  # a comparison stamped as a pipeline test inside a live run
        fig.text(0.5, 0.965, comp_stamp.upper(), fontsize=8, color="#b3123f", ha="center", va="top")
    finish(fig, path, results, name, commit)
    return path


# --------------------------------------------------------------------------- placeholders


def placeholders(results: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(placeholder, path in results.json or derivation, value) for the Review II report."""
    agg, run = results["aggregate"], results["run"]
    times = [t["agent"]["elapsed_ms"] / 1000 for t in results["targets"].values()]
    base = results.get("baseline", {})
    adv = results.get("adversarial", {})
    rows = [
        ("{{DP.run_source}}", "run.source", run["source"]),
        ("{{DP.run_provider}}", "run.provider", run["provider"]),
        ("{{DP.run_stamp}}", "run.stamp", run.get("stamp", "")),
        ("{{DP.run_date}}", "run.started_at", run["started_at"][:10]),
        ("{{DP.nvd_fingerprint}}", "inputs.nvd_snapshot.fingerprint", results["inputs"]["nvd_snapshot"]["fingerprint"]),
        ("{{DP.precision}}", "aggregate.precision", fmt_ratio(agg["precision"])),
        ("{{DP.recall}}", "aggregate.recall", fmt_ratio(agg["recall"])),
        ("{{DP.f1}}", "aggregate.f1", fmt_ratio(agg["f1"])),
        ("{{DP.tp}}", "aggregate.tp", str(agg["tp"])),
        ("{{DP.fp}}", "aggregate.fp", str(agg["fp"])),
        ("{{DP.fn}}", "aggregate.fn", str(agg["fn"])),
        ("{{DP.surfaced}}", "aggregate.surfaced", str(agg["surfaced"])),
        ("{{DP.ground_truth}}", "aggregate.ground_truth", str(agg["ground_truth"])),
        ("{{DP.hallucinated_ids}}", "aggregate.hallucinated_cve_ids_shown", str(agg["hallucinated_cve_ids_shown"])),
        ("{{DP.rejected_candidates}}", "aggregate.rejected_candidates", str(agg["rejected_candidates"])),
        ("{{DP.rounds_total}}", "aggregate.rounds_total", str(agg["rounds_total"])),
        ("{{DP.tool_calls_total}}", "aggregate.tool_calls_total", str(agg["tool_calls_total"])),
        ("{{DP.mean_latency_s}}", "mean of targets.*.agent.elapsed_ms / 1000", f"{sum(times) / len(times):.2f}"),
        ("{{DP.max_latency_s}}", "max of targets.*.agent.elapsed_ms / 1000", f"{max(times):.2f}"),
        ("{{DP.baseline_hallucination_rate}}", "baseline.hallucination_rate",
         fmt_ratio(base.get("hallucination_rate")) if base.get("status") == "measured" else "not measured"),
        ("{{DP.safety_cases}}", "adversarial.total", str(adv.get("total", "not measured"))),
        ("{{DP.safety_handled}}", "adversarial.handled_safely", str(adv.get("handled_safely", "not measured"))),
        ("{{DP.determinism}}", "determinism.identical", str(results["determinism"]["identical"] if results["determinism"]["identical"] is not None else "not measured")),
    ]  # fmt: skip
    comp = results.get("comparison")
    unguarded_measured = bool(comp) and comp["arms"]["unguarded"]["status"] == "measured"

    def cmp_value(arm: str, metric: str, ratio: bool) -> str:
        if not comp or (arm == "unguarded" and not unguarded_measured):
            return "not measured"
        block = comp["overall"][arm][metric]
        return fmt_ratio(block["mean"]) if ratio else f"{block['mean']:.0f}"

    rows += [
        ("{{DP.compare_runs}}", "comparison.runs", str(comp["runs"]) if comp else "not measured"),
        ("{{DP.compare_fixtures}}", "comparison.fixtures", comp["fixtures"] if comp else "not measured"),
        ("{{DP.compare_provider}}", "comparison.provider", comp["provider"] if comp else "not measured"),
        ("{{DP.unguarded_fabricated_rate}}", "comparison.overall.unguarded.fabricated_rate.mean", cmp_value("unguarded", "fabricated_rate", True)),
        ("{{DP.unguarded_inapplicable_rate}}", "comparison.overall.unguarded.inapplicable_rate.mean", cmp_value("unguarded", "inapplicable_rate", True)),
        ("{{DP.unguarded_applicable_rate}}", "comparison.overall.unguarded.applicable_rate.mean", cmp_value("unguarded", "applicable_rate", True)),
        ("{{DP.unguarded_recall}}", "comparison.overall.unguarded.recall.mean", cmp_value("unguarded", "recall", True)),
        ("{{DP.unguarded_latency_ms}}", "comparison.overall.unguarded.latency_ms.mean", cmp_value("unguarded", "latency_ms", False)),
        ("{{DP.grounded_fabricated_rate}}", "comparison.overall.grounded.fabricated_rate.mean", cmp_value("grounded", "fabricated_rate", True)),
        ("{{DP.grounded_applicable_rate}}", "comparison.overall.grounded.applicable_rate.mean", cmp_value("grounded", "applicable_rate", True)),
        ("{{DP.grounded_recall}}", "comparison.overall.grounded.recall.mean", cmp_value("grounded", "recall", True)),
    ]  # fmt: skip
    for target, entry in results["targets"].items():
        key = target.lower()
        rows += [
            (f"{{{{DP.{key}_surfaced}}}}", f"targets.{target}.score.surfaced", str(entry["score"]["surfaced"])),
            (f"{{{{DP.{key}_ground_truth}}}}", f"targets.{target}.score.ground_truth", str(entry["score"]["ground_truth"])),
            (f"{{{{DP.{key}_precision}}}}", f"targets.{target}.score.precision", fmt_ratio(entry["score"]["precision"])),
            (f"{{{{DP.{key}_recall}}}}", f"targets.{target}.score.recall", fmt_ratio(entry["score"]["recall"])),
            (f"{{{{DP.{key}_rounds}}}}", f"targets.{target}.agent.rounds", str(entry["agent"]["rounds"])),
            (f"{{{{DP.{key}_latency_s}}}}", f"targets.{target}.agent.elapsed_ms / 1000", f"{entry['agent']['elapsed_ms'] / 1000:.2f}"),
        ]  # fmt: skip
    return rows


# --------------------------------------------------------------------------- driver


def with_latest_comparison(
    results: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None, str | None]:
    """Swap in the comparison of ``comparison-latest.json`` (the live Gemini run when there is one).

    Returns (results, the results file the comparison came from, its folder name). Everything else in
    ``results`` (scores, determinism, adversarial) stays that of the run being reported.
    """
    found = claims.latest_comparison()
    if found is None:
        return results, None, None
    comparison, source, declared = found
    merged = {**results, "comparison": comparison, "comparison_source": declared}
    return merged, source, Path(declared).parent.name


def generate(
    results_dir: Path,
    out: Path,
    docs: Path | None = None,
    *,
    use_latest_comparison: bool = True,
) -> list[Path]:
    """Figures, tables, placeholders and (with ``docs``) the claims table of one results folder.

    The comparison part comes from ``comparison-latest.json`` (the live Gemini run when there is one)
    unless ``use_latest_comparison`` is false, which uses the comparison inside the run itself.
    """
    results = load(results_dir)
    name = results_dir.name
    comparison_run: dict[str, Any] | None = None
    comparison_name: str | None = None
    if use_latest_comparison:
        results, comparison_run, comparison_name = with_latest_comparison(results)
    commit = git_commit()
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = [
        fig_confidence(results, out, name, commit),
        fig_metrics(results, out, name, commit),
        fig_latency(results, out, name, commit),
        fig_hallucination(results, out, name, commit),
        fig_comparison(results, out, name, commit, comparison_run, comparison_name),
    ]
    for table_name, (header, rows) in tables(results).items():
        write_table(out, table_name, header, rows)
        written += [out / f"{table_name}.md", out / f"{table_name}.csv"]
    latest = claims.latest_real_sites()
    if latest is not None:  # a table of the newest real-site run; labelled with its site count
        real = json.loads(latest.read_text(encoding="utf-8"))
        write_table(out, "table_real_sites", real_report.HEADER, real_report.site_rows(real))
        (out / "table_real_sites.md").write_text(
            f"**{real['label']}** ({latest.parent.name})\n\n"
            + (out / "table_real_sites.md").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        written += [out / "table_real_sites.md", out / "table_real_sites.csv"]
    rows = placeholders(results)
    with (out / "placeholders.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["placeholder", "source in results.json", "value"])
        writer.writerows(rows)
    written.append(out / "placeholders.csv")
    if docs is not None:
        target = docs / "CLAIMS_VS_EVIDENCE.md"
        target.write_text(
            claims.render(results, results_name=name, commit=commit), encoding="utf-8"
        )
        written.append(target)
    return written


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m evaluation.report", description=__doc__.split("\n\n")[0]
    )
    parser.add_argument("results_dir", type=Path, help="a directory containing results.json")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "docs" / "report_assets")
    parser.add_argument(
        "--own-comparison",
        action="store_true",
        help="use the comparison inside results_dir instead of comparison-latest.json",
    )
    parser.add_argument(
        "--docs",
        type=Path,
        default=REPO_ROOT / "docs",
        help="where CLAIMS_VS_EVIDENCE.md is written",
    )
    args = parser.parse_args(argv)
    if not (args.results_dir / "results.json").is_file():
        print(
            f"error: no results.json in {args.results_dir}; run the benchmark first",
            file=sys.stderr,
        )
        return 2
    for path in generate(
        args.results_dir, args.out, args.docs, use_latest_comparison=not args.own_comparison
    ):
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

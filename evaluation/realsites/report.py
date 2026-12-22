"""``results.md`` of a real-site run, and the small table the report generator uses."""

from __future__ import annotations

from typing import Any

from . import scoring


def _fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _row(cells: list[str]) -> str:
    return "| " + " | ".join(cells) + " |"


def site_rows(results: dict[str, Any]) -> list[list[str]]:
    rows: list[list[str]] = []
    for site in results["sites"]:
        if site["status"] != "scored":
            rows.append([site["site"], site["owner_permission"], site["status"], "-", "-", "-"])
            continue
        if not site["components"]:
            rows.append(
                [
                    site["site"],
                    site["owner_permission"],
                    "scored",
                    "(no true components listed)",
                    "-",
                    "-",
                ]
            )
        for comp in site["components"]:
            scoring_ = comp.get("cve_scoring")
            cves = (
                f"TP {scoring_['tp']} / FP {scoring_['fp']} / FN {scoring_['fn']}"
                if isinstance(scoring_, dict)
                else (f"{len(comp['surfaced_cves'])} surfaced; {scoring_}" if scoring_ else "-")
            )
            rows.append(
                [
                    site["site"],
                    site["owner_permission"],
                    "scored",
                    f"{comp['product']} (true {comp['true_version'] or 'hidden'}, read {comp['detected_version'] or 'none'})",
                    comp["version_outcome"],
                    cves,
                ]
            )
    return rows


HEADER = [
    "Site",
    "Permission",
    "Status",
    "Component",
    "Version outcome",
    "CVEs vs oracle (true version)",
]


def render_md(results: dict[str, Any]) -> str:
    agg, run = results["aggregate"], results["run"]
    outcomes = agg["version_outcomes"]
    cov = agg["coverage_sites_exposing_a_version"]
    micro = agg["micro"]
    lines = [
        "# Real-site evaluation",
        "",
        f"**{results['label'].upper()}**",
        "",
        f"**{results['stamp'].upper()}**",
        "",
        f"- Started {run['started_at']} UTC; provider `{run['provider']}`{' (model ' + run['model'] + ')' if run.get('model') else ''}; telemetry source `{run['telemetry_source']}`; "
        f"NVD snapshot `{run['nvd_snapshot']}`.",
        f"- {run['recon']}.",
        "- Every site was listed with `owner_permission` of `own` or `explicit_permission_testing_site`; "
        "the true components come from the sites file (their source is named per component).",
        "",
        "## Version reading",
        "",
        f"Sites listed {agg['sites_listed']}, scored {agg['sites_scored']}"
        + (
            "; not scored: " + ", ".join(f"{k} ({v})" for k, v in agg["sites_not_scored"].items())
            if agg["sites_not_scored"]
            else ""
        )
        + ".",
        "",
        _row(["Outcome", "Components"]),
        _row(["---", "---"]),
        *(_row([name.replace("_", " "), str(count)]) for name, count in outcomes.items()),
        "",
        "- `correct`: version read equals the true version. `wrong`: a version was read and it is not the true one (an error). "
        "`not observed`: the true version is known, the system reported none. `unknown correct`: the true version is hidden and the "
        "system reported none. `unverifiable`: hidden truth but a version was asserted. `missed`: component not detected.",
        "",
        "Coverage (share of scored sites that expose at least one version): "
        + (
            f"{cov['sites']} of {cov['of']} ({cov['share']:.0%})"
            if cov
            else "not measured (no scored site)"
        )
        + ".",
        "",
        "## CVEs against the oracle for the TRUE version",
        "",
        f"Components with a correct version: {micro['components_with_correct_version']}. "
        f"TP {micro['tp']}, FP {micro['fp']}, FN {micro['fn']}; precision {_fmt(micro['precision'])}, "
        f"recall {_fmt(micro['recall'])}, F1 {_fmt(micro['f1'])}.",
        "",
        f"CVEs surfaced for a misread version: {agg['misread_version_cost']['cves_surfaced_for_misread_versions']} "
        f"(of which not in the true version's set: {agg['misread_version_cost']['of_which_not_in_the_true_version_set']}). "
        "These are reported separately and are not part of precision or recall.",
        "",
        "## Distribution back-port risk",
        "",
        (
            "Sites whose headers look like a distribution package (fixes may be back-ported; their CVEs are "
            f"**{scoring.BACKPORT_LABEL}**): " + ", ".join(agg["distro_backport_risk_sites"]) + "."
            if agg["distro_backport_risk_sites"]
            else "No scored site showed a distribution marker in its Server / X-Powered-By header."
        ),
        "",
        "## Per site",
        "",
        _row(HEADER),
        _row(["---"] * len(HEADER)),
        *(_row(r) for r in site_rows(results)),
        "",
    ]
    undeclared = [
        (s["site"], s["undeclared_detections"])
        for s in results["sites"]
        if s["undeclared_detections"]
    ]
    if undeclared:
        lines += ["## Detected but not declared in the sites file (not scored)", ""]
        lines += [
            f"- {site}: "
            + ", ".join(f"{d['id']} {d.get('version') or '(no version)'}" for d in detections)
            for site, detections in undeclared
        ]
        lines.append("")
    lines += ["## Not measured", ""] + [f"- {item}" for item in results["not_measured"]]
    lines += [
        "",
        "## Limits",
        "",
        "- The true components are only as good as the sites file; the ground truth for CVEs is derived from the same NVD data the "
        "system uses (independent code, same source).",
        f"- {results['label']}. A high score here says nothing about other sites.",
        "",
    ]
    return "\n".join(lines)

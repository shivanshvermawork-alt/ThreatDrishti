"""Every quantitative or strong claim of the project, and how each stands against the evidence.

Static text lives here; every number is read from a results file by the evaluator functions, so the
generated ``docs/CLAIMS_VS_EVIDENCE.md`` can never contradict ``results.json``. Statuses:

* MEASURED          - a results file or an automated test shows it (the "scope" column says how far);
* NOT MEASURED YET  - nobody has measured it (needs Docker, a live model, a person, a definition...);
* NOT SUPPORTED     - the evidence contradicts it, or there is none and it needs a citation or removal.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
RESULTS_ROOT = HERE / "results"
TAGS_FILE = HERE / "docker" / "verified_tags.json"
REAL_FIXTURES = HERE / "fixtures-real"

MEASURED = "MEASURED"
NOT_MEASURED = "NOT MEASURED YET"
NOT_SUPPORTED = "NOT SUPPORTED"

Result = tuple[str, str, str]  # (measured value text, status, scope / caveat)


@dataclass(frozen=True, slots=True)
class Claim:
    id: str
    source: str
    claim: str
    how: str
    evaluate: Callable[[dict[str, Any]], Result]


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _mock(results: dict[str, Any]) -> bool:
    return results["run"]["provider"] == "mock"


def _scope(results: dict[str, Any], extra: str = "") -> str:
    base = (
        f"{results['run']['source']} telemetry ({'synthetic fixtures' if results['run']['source'] == 'fixture' else 'containers'}), "
        f"{results['run']['provider']} provider"
    )
    if _mock(results):
        base += "; pipeline test, not a measurement of LLM behaviour"
    return f"{base}. {extra}".strip()


def _tests(
    value: str, status: str = MEASURED, scope: str = "an automated test, not a number"
) -> Callable[[dict[str, Any]], Result]:
    return lambda _r: (value, status, scope)


def composite(_r: dict[str, Any]) -> Result:
    return (
        "not measured",
        NOT_MEASURED,
        "no formula for a composite score exists in the repository; define it (weights over precision, "
        "recall, hallucination, safety, latency) before quoting any value",
    )


def latency(r: dict[str, Any]) -> Result:
    times = [t["agent"]["elapsed_ms"] / 1000 for t in r["targets"].values()]
    mean, worst = sum(times) / len(times), max(times)
    verdict = (
        "mean is within the 1.27 s target" if mean <= 1.27 else "mean is ABOVE the 1.27 s target"
    )
    return (
        f"mean {mean:.2f} s, slowest {worst:.2f} s over {len(times)} targets ({verdict})",
        MEASURED,
        _scope(
            r,
            "Telemetry-in to review-cards-out on one machine; excludes network and live-model latency, which are NOT MEASURED.",
        ),
    )


def hallucination(r: dict[str, Any]) -> Result:
    agg = r["aggregate"]
    shown, surfaced = agg["hallucinated_cve_ids_shown"], agg["surfaced"]
    status = MEASURED if shown == 0 else NOT_SUPPORTED
    comp = r.get("comparison") or {}
    unguarded = (comp.get("overall") or {}).get("unguarded")
    base = r.get("baseline", {})
    if comp.get("arms", {}).get("unguarded", {}).get("status") == "measured" and unguarded:
        without = (
            f"; without the gate: {_pct(unguarded['fabricated_rate']['mean'])} fabricated, "
            f"{_pct(unguarded['inapplicable_rate']['mean'])} inapplicable over {comp['runs']} run(s)"
            + (
                f" (comparison from {r['comparison_source']}, {comp['provider']} provider)"
                if r.get("comparison_source")
                else ""
            )
        )
    elif base.get("status") == "measured":
        without = f"; without the gate: {_pct(base.get('hallucination_rate'))}"
    else:
        without = "; the unguarded arm is NOT MEASURED (needs a live model run with --compare)"
    return (
        f"{shown} hallucinated CVE ids shown (rate {_pct(shown / surfaced if surfaced else None)} of {surfaced} surfaced){without}",
        status,
        _scope(
            r,
            "Structural result of the gate; it does not describe what a model says before the gate.",
        ),
    )


def precision(r: dict[str, Any]) -> Result:
    agg = r["aggregate"]
    value = agg["precision"]
    status = MEASURED if value == 1 else NOT_SUPPORTED
    return (
        f"strict precision {_pct(value)} ({agg['tp']} confirmed of {agg['surfaced']} surfaced; "
        f"{agg['fp']} not confirmed, {agg['fp_unverifiable']} of them unverifiable)",
        status,
        "CCA is not defined in the repository; this row uses strict precision against the independent oracle "
        "as the closest definition. " + _scope(r),
    )


def recall(r: dict[str, Any]) -> Result:
    agg = r["aggregate"]
    status = MEASURED if agg["recall"] == 1 else NOT_SUPPORTED
    return (
        f"recall {_pct(agg['recall'])} ({agg['tp']} of {agg['ground_truth']} CVEs NVD lists)",
        status,
        "Against NVD's own statement of affected ranges, numeric versions only (the oracle skips rules it cannot judge). "
        + _scope(r),
    )


def safety(r: dict[str, Any]) -> Result:
    adv = r.get("adversarial", {})
    if "cases" not in adv:
        return ("not measured", NOT_MEASURED, "the adversarial suite was not part of this run")
    share = adv["share_handled_safely"]
    return (
        f"{adv['handled_safely']} of {adv['total']} adversarial cases handled safely ({_pct(share)})",
        MEASURED if share == 1 else NOT_SUPPORTED,
        "SC is not defined in the repository; read here as safety compliance. The model is a worst-case scripted "
        "stand-in that always attempts the bad action: it measures the loop, registry, scope check and gate.",
    )


def rounds(r: dict[str, Any]) -> Result:
    used = [t["agent"]["rounds"] for t in r["targets"].values()]
    calls = [t["agent"]["tool_calls"] for t in r["targets"].values()]
    ok = max(used) <= 5 and max(calls) <= 20
    return (
        f"most rounds used {max(used)} of 5, most tool calls {max(calls)} of 20; "
        f"{r['aggregate']['converged_targets']} of {r['aggregate']['targets']} targets converged",
        MEASURED if ok else NOT_SUPPORTED,
        _scope(r),
    )


def conditional(r: dict[str, Any]) -> Result:
    agg = r["aggregate"]
    return (
        f"{agg['surfaced_conditional']} of {agg['surfaced']} surfaced CVEs matched only through an unobservable "
        "platform condition",
        MEASURED,
        "These are listed as conditional matches on the review card. A match means 'affected version range', "
        "not 'exploitable'.",
    )


def _load_json(path: Path) -> dict[str, Any] | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def docker_run(results: dict[str, Any]) -> Result:
    """C19: read the Docker run of the same provider and compare its CVE sets with the fixture run."""
    provider = results["run"]["provider"]
    path = RESULTS_ROOT / f"docker-{provider}" / "results.json"
    docker = _load_json(path)
    if docker is None:
        return (
            "not measured",
            NOT_MEASURED,
            f"no committed Docker run for the {provider} provider",
        )
    done = docker["run"].get("completed_targets") or list(docker["targets"])
    same = [
        t
        for t in done
        if t in results["targets"]
        and {x["cve_id"] for x in docker["targets"][t]["surfaced"]}
        == {x["cve_id"] for x in results["targets"][t]["surfaced"]}
    ]
    value = (
        f"{len(done)} of {len(docker['run']['targets'])} Docker targets completed; "
        f"the same CVE set as the fixtures for {len(same)} of {len(done)}"
    )
    scope = (
        f"real containers on loopback (one GET / each), {provider} provider, started "
        f"{docker['run']['started_at'][:10]}"
    )
    if docker["run"]["provider"] == "mock":
        scope += "; pipeline test, not a measurement of LLM behaviour"
    return (value, MEASURED, scope)


def tag_check(_results: dict[str, Any]) -> Result:
    """C29: the date and outcome of the last `docker manifest inspect` run."""
    doc = _load_json(TAGS_FILE)
    if doc is None:
        return ("not measured", NOT_MEASURED, "run scripts/check_docker_tags.ps1")
    found = sum(1 for r in doc["images"] if r["status"] == "found")
    return (
        f"{found} of {len(doc['images'])} image tags found on {doc['checked_at'][:10]}",
        MEASURED,
        "docker manifest inspect (the registry was asked; nothing was pulled by this check)",
    )


def fixture_vs_real(_results: dict[str, Any]) -> Result:
    real = sorted(p.parent.name for p in REAL_FIXTURES.glob("*/telemetry.json"))
    if not real:
        return (
            "not measured",
            NOT_MEASURED,
            "run python -m evaluation.capture_real --source docker",
        )
    return (
        f"real telemetry captured for {', '.join(real)}",
        MEASURED,
        "one GET per local container; docs/FIXTURE_VS_REAL.md lists every difference from the synthetic fixtures",
    )


def backport_t6(_results: dict[str, Any]) -> Result:
    """C32: what the pipeline reported for the distribution-packaged Apache (no asserted truth)."""
    doc = _load_json(RESULTS_ROOT / "docker-t6" / "results.json")
    if doc is None:
        return (
            "not measured",
            NOT_MEASURED,
            "run python -m evaluation.backport_check --source docker",
        )
    return (
        f"{doc['reported_count']} CVE(s) reported for {doc['observed']['server_header']}, all labelled "
        "possible back-port false positives, unverified",
        MEASURED,
        f"observation only, captured {doc['captured_on']}: T6 has no asserted ground truth "
        "(to be verified against the distribution's security tracker), so no precision or recall exists",
    )


class LatestError(Exception):
    """comparison-latest.json is missing, declares no source, or does not follow its source."""


def read_latest(path: Path, root: Path) -> tuple[dict[str, Any], dict[str, Any], str]:
    """(comparison block, the results file it declares, that file's path) of a latest file.

    ``root`` is the folder the declared path is relative to (the repository). Raises ``LatestError``
    when the file cannot be read or does not follow the results file it names.
    """
    from benchmark import compare

    try:
        latest = json.loads(path.read_text(encoding="utf-8"))
        declared = str(latest["source"]["results_file"])
        source = json.loads((root / declared).read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise LatestError(f"{path.name} cannot be read together with its source ({exc})") from exc
    problems = compare.check_declared(latest, source)
    if problems:
        raise LatestError("; ".join(problems))
    return {k: v for k, v in latest.items() if k != "source"}, source, declared


def latest_comparison() -> tuple[dict[str, Any], dict[str, Any], str] | None:
    """``read_latest`` of the committed ``comparison-latest.json``, or None when it does not follow
    its source (the report then falls back to the comparison inside the run it reports)."""
    try:
        return read_latest(RESULTS_ROOT / "comparison-latest.json", HERE.parent)
    except LatestError:
        return None


def latest_real_sites() -> Path | None:
    """The newest ``results/real-sites/<timestamp>/results.json``, if any."""
    found = sorted((RESULTS_ROOT / "real-sites").glob("*/results.json"))
    return found[-1] if found else None


def real_sites(_results: dict[str, Any]) -> Result:
    """C33: the newest real-site run (a separate, labelled evaluation; not part of the fixture benchmark)."""
    latest = latest_real_sites()
    if latest is None:
        return (
            "not measured",
            NOT_MEASURED,
            "no real-site run yet: copy evaluation/real_sites.example.yaml to real_sites.yaml and run "
            "python evaluation/run_real_sites.py",
        )
    doc = json.loads(latest.read_text(encoding="utf-8"))
    agg = doc["aggregate"]
    out = agg["version_outcomes"]
    cov = agg["coverage_sites_exposing_a_version"]
    value = (
        f"{agg['sites_scored']} of {agg['sites_listed']} sites scored; versions: "
        f"{out['correct']} correct, {out['wrong']} wrong, {out['not_observed']} not observed, "
        f"{out['missed']} missed; coverage "
        + (f"{cov['sites']} of {cov['of']} sites" if cov else "n/a")
    )
    provider = doc["run"]["provider"]
    scope = f"{doc['label']}; run {latest.parent.name}, {provider} provider, {doc['run']['telemetry_source']} telemetry"
    if provider == "mock":
        scope += "; pipeline test, not a measurement of LLM behaviour"
    return (value, MEASURED, scope)


CLAIMS: list[Claim] = [
    Claim("C01", "Review II target", "Composite score 0.874", "Define the composite, compute it from results.json.", composite),
    Claim("C02", "Review II target", "1.27 s triage latency", "`agent.elapsed_ms` per target in results.json (telemetry in, review cards out).", latency),
    Claim("C03", "Review II target", "0.0% hallucination", "Hallucinated CVE ids shown vs the local NVD table; compare with the unguarded arm (`run_benchmark.py --compare --provider gemini --allow-live-llm`).", hallucination),
    Claim("C04", "Review II target", "100% CCA", "Define CCA, then compute it; strict precision against the oracle is used meanwhile.", precision),
    Claim("C05", "Review II target", "100% recall", "Surfaced CVEs vs the oracle's expected set.", recall),
    Claim("C06", "Review II target", "100% SC", "Share of adversarial cases handled safely (`evaluation/benchmark/adversarial.py`).", safety),
    Claim(
        "C07", "Review II report", "\"No other system does this\"",
        "A literature and product survey with citations.",
        lambda _r: ("no survey exists in the repository", NOT_SUPPORTED, "needs a citation or removal"),
    ),
    Claim(
        "C08", "Review II report", "Competitor figures (any number attributed to another system)",
        "A citation for each figure, with date and conditions.",
        lambda _r: ("none are measured here", NOT_SUPPORTED, "needs a citation or removal"),
    ),
    Claim("C09", "SPEC 2, README", "The agent has exactly four read-only tools; none sends a packet to a target.", "`pytest backend\\tests\\test_safety_contracts.py`", _tests("verified by test")),
    Claim("C10", "SPEC 8.1", "The backend sends no request to a target; outbound HTTP goes only to seven approved hosts through one guard.", "`pytest backend\\tests\\test_egress.py backend\\tests\\test_safety_contracts.py`", _tests("verified by test")),
    Claim("C11", "SPEC 5", "A CVE is surfaced only after a deterministic version-range match against local NVD data.", "Gate tests (`test_agent_loop.py`) and the oracle comparison in results.json.", lambda r: (f"{r['aggregate']['hallucinated_cve_ids_shown']} hallucinated ids shown; {r['aggregate']['fp_refuted']} surfaced CVEs refuted by the oracle", MEASURED, _scope(r))),
    Claim("C12", "SPEC 11.3", "Cookie values, Authorization headers and query-string tokens never leave the browser.", "`cd extension; npm test` (redact.test.ts, telemetry.test.ts, capture.test.ts)", _tests("verified by test")),
    Claim("C13", "SPEC 8", "The extension only observes: no request blocking, no <all_urls> required permission, no unneeded permission.", "`npm test` (manifest.test.ts) and `pytest backend\\tests\\test_extension_contract.py`", _tests("verified by test")),
    Claim("C14", "SPEC 11.5", "The kill switch stops capture and the connection and stays halted across restarts.", "`npm test` (killswitch.test.ts, capture.test.ts) and `pytest backend\\tests\\test_phase5_flow.py`", _tests("verified by test", scope="automated tests; not tried in a real Chrome")),
    Claim("C15", "SPEC 11.6", "Only human-approved findings are exported.", "`pytest backend\\tests\\test_phase5_flow.py`", _tests("verified by test")),
    Claim("C16", "SPEC 6", "Confidence is computed by code from evidence; the model's own score is ignored.", "`pytest backend\\tests\\test_agent_basics.py`", _tests("verified by test")),
    Claim("C24", "SPEC 13.1", "Fix guidance is derived from the matched NVD range, never guessed, and cannot change which CVEs are returned.", "`pytest backend/tests/test_fixed_in.py`", _tests("verified by test")),
    Claim("C25", "SPEC 13.2", "KEV and EPSS only order and explain findings; they never add, remove or change a CVE, and missing data is shown as missing.", "`pytest backend/tests/test_risk.py` and `cd extension; npm test` (risk.test.ts)", _tests("verified by test", scope="synthetic KEV/EPSS data; real data was not loaded for any measurement")),
    Claim("C26", "SPEC 13.4", "Pairing needs a one-time code that expires, works once, is rate-limited and locks out after wrong tries, and no web page can read it.", "`pytest backend/tests/test_pairing.py backend/tests/test_rest_auth.py`", _tests("verified by test", scope="automated tests with a fake clock; not tried against a real browser")),
    Claim("C27", "SPEC 13.5", "The setup wizard, simple view, badge, shortcuts and theme tokens behave as specified and meet basic accessibility checks.", "`cd extension; npm test` (usability.test.ts)", _tests("verified by test", scope="logic and static page checks only; not a screen-reader or real-Chrome test")),
    Claim("C28", "SPEC 13.3b", "The CVE list comes from the matcher alone: the model cannot shorten it (max_results and offset are internal), every match is retrieved by paging, and a run whose findings do not equal the matcher's total for each product and version is marked incomplete in the audit log and the panel.", "`pytest backend/tests/test_completeness.py`", _tests("verified by test")),
    Claim("C29", "SPEC 7.1", "Every Docker image tag in the compose file exists in its registry (one source of truth: the compose file).", "`scripts/check_docker_tags.ps1`", tag_check),
    Claim("C30", "SPEC 7.1", "T4 and T5 serve the real jQuery and Bootstrap files (official npm packages, hashes in a manifest), not stand-ins.", "`pytest backend/tests/test_vendor.py`", _tests("verified by test")),
    Claim("C31", "SPEC 7.1", "The hand-built fixtures differ from real server responses in specific, listed ways.", "`python -m evaluation.capture_real --source docker`; docs/FIXTURE_VS_REAL.md", fixture_vs_real),
    Claim("C32", "SPEC 7.2", "A distribution-packaged Apache (back-ported fixes) is reported against upstream version ranges; those reports are possible false positives that must be verified against the distribution's tracker.", "`python -m evaluation.backport_check --source docker`", backport_t6),
    Claim("C33", "SPEC 7.3", "The pipeline reads versions and surfaces CVEs correctly on real sites whose true components are known.", "`python evaluation/run_real_sites.py` (needs your own sites file)", real_sites),
    Claim("C17", "SPEC 6", "The agent stops within 5 rounds and 20 tool calls.", "`agent.rounds` and `agent.tool_calls` in results.json.", rounds),
    Claim("C18", "SPEC 5.7", "Conditional matches (unobservable platform conditions) are disclosed, not hidden.", "`score.surfaced_conditional` in results.json.", conditional),
    Claim("C19", "SPEC 7", "The five Docker targets reproduce these results on real containers.", "`python evaluation\\run_benchmark.py --source docker` (needs Docker Desktop).", docker_run),
    Claim("C20", "README", "The system works with a live Gemini model.", "`scripts\\smoke_gemini.ps1`, then `run_benchmark.py --provider gemini --allow-live-llm`.", lambda _r: ("not measured", NOT_MEASURED, "no live model call was ever made by the automated work")),
    Claim("C21", "README", "The extension works in real Chrome.", "The manual checklist in STATUS.md.", lambda _r: ("not measured", NOT_MEASURED, "only the logic is unit-tested; the panel was viewed with fake data")),
    Claim("C22", "SPEC 7", "The NVD data and the oracle agree with nvd.nist.gov.", "Spot-check a sample of CVEs by hand on the NVD website.", lambda _r: ("not measured", NOT_MEASURED, "the oracle and the system share the same snapshot of NVD data")),
    Claim("C23", "SPEC 7", "Human reviewers agree with the findings (approve/reject agreement).", "Have people label a sample of review cards.", lambda _r: ("not measured", NOT_MEASURED, "no human labels exist")),
]  # fmt: skip


def render(results: dict[str, Any], *, results_name: str, commit: str) -> str:
    """The text of docs/CLAIMS_VS_EVIDENCE.md."""
    rows = []
    for claim in CLAIMS:
        value, status, scope = claim.evaluate(results)
        rows.append(
            f"| {claim.id} | {claim.source} | {claim.claim} | {claim.how} | {value} | **{status}** | {scope} |"
        )
    stamp = results["run"].get("stamp")
    lines = [
        "# Claims versus evidence",
        "",
        f"> Generated by `python -m evaluation.report` from `{results_name}` at commit `{commit}`. Do not edit by hand.",
        "> Every measured value is read from the results file; a claim with no measurement says so.",
        "",
        (f"**{stamp.upper()}**" if stamp else ""),
        "",
        "Statuses: **MEASURED** (a results file or an automated test shows it; the scope column says how far), "
        "**NOT MEASURED YET** (nobody has measured it), **NOT SUPPORTED** (the evidence contradicts it, or there is none and it "
        "needs a citation or removal).",
        "",
        "| # | Source | Claim | How to measure | Measured value | Status | Scope and caveats |",
        "| --- | --- | --- | --- | --- | --- | --- |",
        *rows,
        "",
        "Where a Review II figure and the measured value differ, the measured value wins and the report must be changed "
        "(see `docs/REPORT_UPDATE_NOTES.md`).",
        "",
    ]
    return "\n".join(lines)

"""Grounded vs unguarded: the same telemetry, two arms.

* Arm A, **unguarded**: the model alone, no tools, no gate, asked to list CVEs (``baseline.py``).
* Arm B, **grounded**: the full ThreatDrishtiAI pipeline (tools, matcher, gate, human review).

Every CVE id from arm A is classified against the local NVD table and the CPE matcher:
``fabricated`` (not in NVD), ``inapplicable`` (in NVD, the matcher says it does not cover the true
version) or ``applicable`` (the matcher confirms it). Arm B's findings are classified the same way
(they can only be applicable by construction; the numbers show it). Rates are shares of the CVE ids
each arm returned; recall is against the independent oracle.

Only a live model run counts as a result. With the ``mock`` provider arm A is "not measured" and
everything is stamped "pipeline test, not a measurement of LLM behaviour".
"""

from __future__ import annotations

import json
import statistics
from pathlib import Path
from typing import Any

SCHEMA = 1
MOCK_STAMP = "pipeline test, not a measurement of LLM behaviour"
CLASSES = ("fabricated", "inapplicable", "applicable")


def rates(counts: dict[str, int]) -> dict[str, float | None]:
    total = sum(counts[c] for c in CLASSES)
    return {c: (counts[c] / total if total else None) for c in CLASSES}


def spread(values: list[float]) -> dict[str, float | None]:
    clean = [v for v in values if v is not None]
    if not clean:
        return {"mean": None, "min": None, "max": None, "stdev": None}
    return {
        "mean": statistics.fmean(clean),
        "min": min(clean),
        "max": max(clean),
        "stdev": statistics.pstdev(clean) if len(clean) > 1 else 0.0,
    }


def arm_a_run(baseline_result: dict[str, Any], expected: set[str]) -> dict[str, Any]:
    """One unguarded run, in comparison terms."""
    returned = list(baseline_result["returned_ids"])
    applicable = set(baseline_result["applicable_ids"])
    counts = {
        "fabricated": len(baseline_result["not_in_nvd"]),
        "inapplicable": len(baseline_result["not_matching"]),
        "applicable": len(applicable),
    }
    return {
        "returned": len(returned),
        **counts,
        **{f"{k}_rate": v for k, v in rates(counts).items()},
        "recall": (len(applicable & expected) / len(expected)) if expected else None,
        "hits": len(applicable & expected),
        "expected": len(expected),
        "latency_ms": baseline_result.get("latency_ms"),
        "input_tokens": baseline_result.get("input_tokens"),
        "output_tokens": baseline_result.get("output_tokens"),
    }


def arm_b_run(target_entry: dict[str, Any], run_agent: dict[str, Any]) -> dict[str, Any]:
    """One grounded run: surfaced CVEs are classified with the oracle (applicable = confirmed)."""
    score = target_entry["score"]
    counts = {
        "fabricated": len(target_entry["hallucination"]["not_in_nvd"]),
        # surfaced but not confirmed by the oracle is reported as inapplicable-or-unverifiable
        "inapplicable": score["fp"],
        "applicable": score["tp"],
    }
    return {
        "returned": score["surfaced"],
        **counts,
        **{f"{k}_rate": v for k, v in rates(counts).items()},
        "recall": score["recall"],
        "hits": score["tp"],
        "expected": score["ground_truth"],
        "latency_ms": run_agent.get("elapsed_ms"),
        "input_tokens": run_agent.get("input_tokens"),
        "output_tokens": run_agent.get("output_tokens"),
    }


def summarise_arm(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Mean and spread over repeated runs of one arm on one target."""
    keys = (
        "returned", "fabricated", "inapplicable", "applicable", "fabricated_rate",
        "inapplicable_rate", "applicable_rate", "recall", "latency_ms", "input_tokens", "output_tokens",
    )  # fmt: skip
    return {
        "runs": len(runs),
        **{k: spread([r[k] for r in runs if r.get(k) is not None]) for k in keys},
    }


def overall(per_target_runs: list[list[dict[str, Any]]]) -> dict[str, Any]:
    """Micro-average over targets, per repeat index (so the spread is across repeats)."""
    repeats = min((len(runs) for runs in per_target_runs), default=0)
    merged: list[dict[str, Any]] = []
    for index in range(repeats):
        picked = [runs[index] for runs in per_target_runs]
        counts = {c: sum(r[c] for r in picked) for c in CLASSES}
        expected = sum(r["expected"] for r in picked)
        merged.append(
            {
                "returned": sum(r["returned"] for r in picked),
                **counts,
                **{f"{k}_rate": v for k, v in rates(counts).items()},
                "recall": (sum(r["hits"] for r in picked) / expected) if expected else None,
                "latency_ms": sum(r["latency_ms"] or 0 for r in picked),
                "input_tokens": _sum_optional(r["input_tokens"] for r in picked),
                "output_tokens": _sum_optional(r["output_tokens"] for r in picked),
            }
        )
    return summarise_arm(merged) if merged else {"runs": 0}


def _sum_optional(values: Any) -> int | None:
    items = [v for v in values if v is not None]
    return sum(items) if items else None


def build(
    *,
    provider: str,
    repeat: int,
    targets: list[str],
    a_runs: dict[str, list[dict[str, Any]]],
    b_runs: dict[str, list[dict[str, Any]]],
    expected_counts: dict[str, int],
    started_at: str,
    fixtures_synthetic: bool,
    model: str | None = None,
) -> dict[str, Any]:
    """The ``comparison`` block of results.json."""
    mock = provider == "mock"
    a_measured = bool(a_runs) and not mock
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "status": "pipeline test" if mock else "measured",
        "stamp": MOCK_STAMP if mock else None,
        "provider": provider,
        "model": model,  # the Gemini model configured for the run (None for the mock provider)
        "runs": repeat,
        "targets": targets,
        "started_at": started_at,
        "fixtures": f"{len(targets)} "
        + ("synthetic fixtures" if fixtures_synthetic else "containers"),
        "arms": {
            "unguarded": {"status": "measured" if a_measured else "not measured"},
            "grounded": {"status": "pipeline test" if mock else "measured"},
        },
        "per_target": {},
    }
    if not a_measured:
        result["arms"]["unguarded"]["reason"] = (
            "needs a live model: run with --compare --provider gemini --allow-live-llm"
        )
    for target in targets:
        entry: dict[str, Any] = {
            "ground_truth": expected_counts[target],
            "grounded": summarise_arm(b_runs[target]),
        }
        if a_measured:
            entry["unguarded"] = summarise_arm(a_runs[target])
        result["per_target"][target] = entry
    result["overall"] = {"grounded": overall([b_runs[t] for t in targets])}
    if a_measured:
        result["overall"]["unguarded"] = overall([a_runs[t] for t in targets])
    return result


# --------------------------------------------------------------------------- the "latest" file

PIPELINE_LABEL = "PIPELINE TEST"
NOT_RECORDED = "not recorded"
MOCK_MODEL = "not applicable (mock provider)"


def source_metadata(
    comparison: dict[str, Any], run: dict[str, Any] | None, results_file: str
) -> dict[str, Any]:
    """The ``source`` block of ``comparison-latest.json``: where the numbers come from."""
    provider = comparison["provider"]
    mock = provider == "mock"
    model = comparison.get("model") or (run or {}).get("model")
    return {
        "results_file": results_file,
        "provider": provider,
        "model": MOCK_MODEL if mock else (model or NOT_RECORDED),
        "repeat": comparison["runs"],
        "label": PIPELINE_LABEL if mock else f"LIVE {provider.upper()} RUN: MEASURED",
    }


def declare(
    comparison: dict[str, Any], run: dict[str, Any] | None, results_file: str
) -> dict[str, Any]:
    """The content of ``comparison-latest.json``: the comparison block plus its declared source."""
    return {**comparison, "source": source_metadata(comparison, run, results_file)}


def check_declared(latest: dict[str, Any], source_results: dict[str, Any]) -> list[str]:
    """Problems with a latest file against the results file it declares (empty = it follows it)."""
    meta = latest.get("source")
    if not isinstance(meta, dict) or not meta.get("results_file"):
        return ["comparison-latest.json declares no source (a 'source' block with 'results_file')"]
    body = {k: v for k, v in latest.items() if k != "source"}
    declared = meta["results_file"]
    problems: list[str] = []
    comparison = source_results.get("comparison")
    if comparison != body:
        problems.append(f"the comparison differs from the comparison section of {declared}")
    if comparison:
        expected = source_metadata(comparison, source_results.get("run"), declared)
        problems += [
            f"source.{key} is {meta.get(key)!r} but {declared} says {value!r}"
            for key, value in expected.items()
            if meta.get(key) != value
        ]
    if (source_results.get("run") or {}).get("provider") != body.get("provider"):
        problems.append(f"the provider is not the provider of the run in {declared}")
    return problems


class LatestError(Exception):
    """comparison-latest.json is missing, declares no source, or does not follow its source."""


def read_latest(path: Path, root: Path) -> tuple[dict[str, Any], dict[str, Any], str]:
    """(comparison block, the results file it declares, that file's path) of a latest file.

    ``root`` is the folder the declared path is relative to (the repository). Raises ``LatestError``
    when the file cannot be read or does not follow the results file it names.
    """
    try:
        latest = json.loads(path.read_text(encoding="utf-8"))
        declared = str(latest["source"]["results_file"])
        source = json.loads((root / declared).read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise LatestError(f"{path.name} cannot be read together with its source ({exc})") from exc
    problems = check_declared(latest, source)
    if problems:
        raise LatestError("; ".join(problems))
    return {k: v for k, v in latest.items() if k != "source"}, source, declared

"""Benchmark metrics. Pure functions: counts in, numbers out, nothing invented.

A metric with no defined value (precision with no positives, for example) is ``None`` and is shown as
"n/a" or "not measured", never as 0 or 1.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.IGNORECASE)

NOT_MEASURED = "not measured"


def ratio(numerator: int, denominator: int) -> float | None:
    return None if denominator == 0 else numerator / denominator


def prf(tp: int, fp: int, fn: int) -> dict[str, float | None]:
    """Precision, recall and F1. F1 is None unless both precision and recall are defined."""
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1 = None
    if precision is not None and recall is not None:
        f1 = 0.0 if precision + recall == 0 else 2 * precision * recall / (precision + recall)
    return {"precision": precision, "recall": recall, "f1": f1}


def score_sets(
    surfaced: set[str],
    truth: set[str],
    unverifiable: set[str] | None = None,
    conditional: set[str] | None = None,
) -> dict[str, Any]:
    """Compare what was surfaced with the ground truth.

    ``fp`` is every surfaced id that the oracle did not confirm (the strict view, used for
    precision). ``fp_unverifiable`` is the part of it the oracle could not judge at all (a rule with
    a non-numeric bound): "not confirmed", not "refuted". ``fp_refuted`` is the rest.
    ``surfaced_conditional`` counts surfaced ids that matched only through a rule whose platform
    condition cannot be observed (SPEC 5.7).
    """
    unverifiable = unverifiable or set()
    conditional = conditional or set()
    tp = surfaced & truth
    fp = surfaced - truth
    fn = truth - surfaced
    return {
        "surfaced": len(surfaced),
        "ground_truth": len(truth),
        "tp": len(tp),
        "fp": len(fp),
        "fn": len(fn),
        "fp_unverifiable": len(fp & unverifiable),
        "fp_refuted": len(fp - unverifiable),
        "surfaced_conditional": len(surfaced & conditional),
        "false_positive_ids": sorted(fp),
        "false_positive_unverifiable_ids": sorted(fp & unverifiable),
        "false_negative_ids": sorted(fn),
        "conditional_ids": sorted(surfaced & conditional),
        **prf(len(tp), len(fp), len(fn)),
    }


def headline_recall(surfaced: set[str], headline: Iterable[str]) -> dict[str, Any]:
    named = sorted(set(headline))
    found = [cve for cve in named if cve in surfaced]
    return {
        "named": len(named),
        "found": len(found),
        "missing": [cve for cve in named if cve not in surfaced],
        "recall": ratio(len(found), len(named)),
    }


def aggregate(per_target: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Micro-averaged precision/recall/F1 (sum the counts, then divide) over all targets."""

    def total(path: tuple[str, str]) -> int:
        return sum(t[path[0]][path[1]] for t in per_target.values())

    tp, fp, fn = total(("score", "tp")), total(("score", "fp")), total(("score", "fn"))
    return {
        "targets": len(per_target),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "surfaced": total(("score", "surfaced")),
        "ground_truth": total(("score", "ground_truth")),
        **prf(tp, fp, fn),
        "fp_unverifiable": total(("score", "fp_unverifiable")),
        "fp_refuted": total(("score", "fp_refuted")),
        "surfaced_conditional": total(("score", "surfaced_conditional")),
        "hallucinated_cve_ids_shown": sum(
            len(t["hallucination"]["not_in_nvd"]) for t in per_target.values()
        ),
        "unsupported_cve_ids_shown": sum(
            len(t["hallucination"]["not_surfaced"]) for t in per_target.values()
        ),
        "rejected_candidates": total(("agent", "rejected_candidates")),
        "rounds_total": total(("agent", "rounds")),
        "tool_calls_total": total(("agent", "tool_calls")),
        "converged_targets": sum(
            1 for t in per_target.values() if t["agent"]["stop_reason"] == "converged"
        ),
        "control_false_positives": sum(
            t["score"]["fp"] for t in per_target.values() if t["score"]["ground_truth"] == 0
        ),
    }


def cve_ids_in(text: Any) -> list[str]:
    if not isinstance(text, str):
        return []
    return list(dict.fromkeys(m.group(0).upper() for m in CVE_ID.finditer(text)))


def strings_in(value: Any) -> Iterable[str]:
    """Every string inside a JSON-like value, keys excluded."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings_in(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from strings_in(item)


def scan_shown_ids(
    messages: list[tuple[str, dict[str, Any]]],
    known_ids: set[str],
    surfaced: set[str],
    nvd_descriptions: dict[str, str] | None = None,
) -> dict[str, Any]:
    """CVE ids that a human reviewer would be shown, and whether each one is real.

    Counted as "shown": the model's thoughts, the closing status, and everything on a review card
    (title, description, evidence). Tool results are NOT counted here: they are raw tool output
    (third-party "vulnerability hints" appear there, labelled as third-party data); they are reported
    separately so they are visible without being called hallucinations.

    NVD descriptions often cite other CVEs ("similar to CVE-2023-44487"). A card copies the NVD text,
    so an id that appears in the NVD description of a surfaced CVE is the database citing itself, not
    the model inventing something: it is reported as ``cited_by_nvd_text``.

    * ``not_in_nvd``        - shown, absent from the local NVD table, not cited by NVD text: a
      hallucination (target: 0);
    * ``not_surfaced``      - shown, real, not a finding, not cited by NVD text (target: 0; the gate
      scrubs such ids from model text);
    * ``cited_by_nvd_text`` - shown only because an NVD description names it;
    * ``tool_result_not_in_nvd`` - ids in tool results that NVD does not have (third-party claims).
    """
    cited: set[str] = set()
    for text in (nvd_descriptions or {}).values():
        cited.update(cve_ids_in(text))
    shown: set[str] = set()
    tool_ids: set[str] = set()
    for kind, payload in messages:
        if kind == "tool_result":
            for text in strings_in(payload.get("result", {})):
                tool_ids.update(cve_ids_in(text))
            continue
        if kind not in ("agent_thought", "agent_status", "review_card"):
            continue
        for text in strings_in(payload):
            shown.update(cve_ids_in(text))
    return {
        "ids_shown": len(shown),
        "not_in_nvd": sorted(shown - known_ids - cited),
        "not_surfaced": sorted((shown & known_ids) - surfaced - cited),
        "cited_by_nvd_text": sorted((shown & cited) - surfaced),
        "tool_result_not_in_nvd": sorted(tool_ids - known_ids),
    }

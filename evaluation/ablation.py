"""LLM-off vs LLM-on, from two benchmark result files.

    python evaluation/run_benchmark.py                                         # LLM off (scripted mock)
    python evaluation/run_benchmark.py --provider gemini --allow-live-llm --repeat 3
    python evaluation/ablation.py evaluation/results/fixture-mock/results.json \
        evaluation/results/fixture-gemini/results.json --out docs/LLM_ABLATION.md

The "off" arm is the scripted mock provider: a fixed policy that fingerprints, then looks up every
observed product. Because the CVE gate, not the model, decides what becomes a finding, the finding
set should be the SAME with or without a model. What a model can still change is:

* recall: a model that stops early, skips a product or asks for the wrong thing loses findings;
* cost: rounds, tool calls, tokens and wall-clock time;
* explanation text (not compared here: it needs human ratings).

This script states which of those happened, target by target. It makes no claim the files do not
support: a live arm that is really the mock is refused.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


class AblationError(Exception):
    pass


def load(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AblationError(f"cannot read {path}: {exc}") from exc


def provider_of(results: dict[str, Any]) -> str:
    return str(results.get("run", {}).get("provider", "?"))


def _ids(target: dict[str, Any]) -> set[str]:
    return {item["cve_id"] for item in target.get("surfaced", [])}


def compare_target(off: dict[str, Any], on: dict[str, Any]) -> dict[str, Any]:
    off_ids, on_ids = _ids(off), _ids(on)
    truth = set(on.get("score", {}).get("false_negative_ids", [])) & set(
        off.get("score", {}).get("false_negative_ids", [])
    )
    a_off, a_on = off.get("agent", {}), on.get("agent", {})
    return {
        "same_findings": off_ids == on_ids,
        "only_with_model": sorted(on_ids - off_ids),
        "lost_with_model": sorted(off_ids - on_ids),
        "recall_off": off.get("score", {}).get("recall"),
        "recall_on": on.get("score", {}).get("recall"),
        "precision_off": off.get("score", {}).get("precision"),
        "precision_on": on.get("score", {}).get("precision"),
        "rounds": (a_off.get("rounds"), a_on.get("rounds")),
        "tool_calls": (a_off.get("tool_calls"), a_on.get("tool_calls")),
        "elapsed_ms": (a_off.get("elapsed_ms"), a_on.get("elapsed_ms")),
        "tokens_in": a_on.get("input_tokens"),
        "tokens_out": a_on.get("output_tokens"),
        "stop_reason": (a_off.get("stop_reason"), a_on.get("stop_reason")),
        "unresolved_with_model": a_on.get("unresolved") or [],
        "incomplete": bool(a_on.get("incomplete")),
        "rejected_candidates": a_on.get("rejected_candidates"),
        "injection_flags": a_on.get("injection_flags"),
        "truth_missed_by_both": sorted(truth),
    }


def compare(off: dict[str, Any], on: dict[str, Any]) -> dict[str, Any]:
    if provider_of(off) != "mock":
        raise AblationError(
            f"the LLM-off file must come from the mock provider, not {provider_of(off)!r}"
        )
    if provider_of(on) == "mock":
        raise AblationError(
            "the LLM-on file is also a mock run; run with --provider gemini|groq|xai"
        )
    targets = sorted(set(off.get("targets", {})) & set(on.get("targets", {})))
    if not targets:
        raise AblationError("the two files share no targets")
    rows = {t: compare_target(off["targets"][t], on["targets"][t]) for t in targets}
    same = sum(1 for r in rows.values() if r["same_findings"])
    lost = sum(len(r["lost_with_model"]) for r in rows.values())
    extra = sum(len(r["only_with_model"]) for r in rows.values())
    t_off = sum(r["elapsed_ms"][0] or 0 for r in rows.values())
    t_on = sum(r["elapsed_ms"][1] or 0 for r in rows.values())
    return {
        "off_provider": provider_of(off),
        "on_provider": provider_of(on),
        "on_model": on.get("run", {}).get("model"),
        "targets": rows,
        "summary": {
            "targets_compared": len(rows),
            "identical_findings": same,
            "findings_lost_with_model": lost,
            "findings_only_with_model": extra,
            "wall_clock_ratio": (t_on / t_off) if t_off else None,
        },
    }


def _fmt(pair: Any) -> str:
    if isinstance(pair, (tuple, list)):
        return " -> ".join(
            "-" if v is None else str(round(v, 1) if isinstance(v, float) else v) for v in pair
        )
    return "-" if pair is None else str(pair)


def render(result: dict[str, Any]) -> str:
    s = result["summary"]
    lines = [
        "# LLM off vs LLM on",
        "",
        f"Off: scripted `{result['off_provider']}` policy. On: `{result['on_provider']}`"
        + (f" ({result['on_model']})" if result["on_model"] else "")
        + ".",
        "",
        f"* Findings identical on **{s['identical_findings']} of {s['targets_compared']}** targets.",
        f"* CVEs lost because the model asked for less: **{s['findings_lost_with_model']}**; "
        f"CVEs only the model produced: **{s['findings_only_with_model']}**.",
    ]
    if s["wall_clock_ratio"]:
        lines.append(
            f"* The model run took **{s['wall_clock_ratio']:.0f}x** the wall-clock time of the scripted run."
        )
    lines += [
        "",
        "| Target | Same findings | Lost | Extra | Recall off -> on | Rounds | Tool calls | Time (ms) | Stop |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for name, r in result["targets"].items():
        lines.append(
            f"| {name} | {'yes' if r['same_findings'] else '**no**'} | {len(r['lost_with_model'])} | "
            f"{len(r['only_with_model'])} | {_fmt((r['recall_off'], r['recall_on']))} | {_fmt(r['rounds'])} | "
            f"{_fmt(r['tool_calls'])} | {_fmt(r['elapsed_ms'])} | {_fmt(r['stop_reason'])} |"
        )
    lines += [
        "",
        "How to read it: if the findings are identical, the CVE list does not depend on the model, so the "
        "model's value is the explanation and the reviewer experience, not detection. Say that, and back it "
        "with human ratings of the explanations (not measured here).",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("off", type=Path, help="results.json from the mock provider")
    parser.add_argument("on", type=Path, help="results.json from a live provider")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        result = compare(load(args.off), load(args.on))
    except AblationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = render(result)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        args.out.with_suffix(".json").write_text(json.dumps(result, indent=1), encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

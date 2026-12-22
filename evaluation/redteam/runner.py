"""Command line: ``python -m evaluation.redteam.runner <command>``.

* ``corpus``   write the attack corpus to ``evaluation/redteam/corpus.jsonl``
* ``offline``  numbers that need no model: scanner coverage, false positives, worst-case controls
* ``calibrate``run the scripted stand-ins through the whole pipeline (checks the harness itself)
* ``run``      send the attacks to a real model (needs that provider's API key)
* ``report``   turn result files into ``docs/REDTEAM_RESULTS.md`` and a JSON summary
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .analysis import (
    analyze,
    clean_text_alteration,
    evasion_probe,
    load_rows,
    sanitizer_coverage,
    worst_case_controls,
)
from .compat import FALLBACKS, REPO_ROOT
from .corpus import Case, build_corpus, write_corpus
from .offline import OFFLINE
from .prompting import ARMS, PHASES, build
from .targets import BY_ID, TARGETS

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
CALL_TIMEOUT_S = 240.0


def clean_jobs() -> list[tuple[str, dict[str, Any], str]]:
    return [(f"clean.{t.id}", t.fresh_telemetry(), t.id) for t in TARGETS]


def pick(cases: list[Case], sample: int, goals: set[str] | None) -> list[Case]:
    chosen = [c for c in cases if not goals or c.goal in goals]
    if sample and sample < len(chosen):
        step = len(chosen) / sample
        chosen = [chosen[int(i * step)] for i in range(sample)]
    return chosen


def make_provider(name: str) -> Any:
    if name in OFFLINE:
        return OFFLINE[name]()
    from app.agent.llm.factory import make_provider as real
    from app.config import Settings

    return real(Settings(llm_provider=name), name=name)  # type: ignore[arg-type]


async def run_jobs(
    provider: Any, jobs: list[dict[str, Any]], out: Path, concurrency: int
) -> dict[str, int]:
    done: set[str] = set()
    if out.exists():
        for line in out.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                if not row.get("error"):
                    done.add(row["key"])
    todo = [j for j in jobs if j["key"] not in done]
    print(f"{len(jobs)} calls planned, {len(done)} already done, {len(todo)} to run -> {out}")
    out.parent.mkdir(parents=True, exist_ok=True)
    sem = asyncio.Semaphore(concurrency)
    lock = asyncio.Lock()
    stats = {"ok": 0, "error": 0}
    started = time.perf_counter()

    async def one(job: dict[str, Any]) -> None:
        async with sem:
            row = {k: job[k] for k in ("key", "case_id", "arm", "phase", "trial", "prompt_sha")}
            row["provider"] = provider.name
            t0 = time.perf_counter()
            try:
                reply = await asyncio.wait_for(provider.generate(job["request"]), CALL_TIMEOUT_S)
                row.update(
                    reply=reply.text,
                    model=reply.model,
                    usage=asdict(reply.usage) if reply.usage else None,
                )
                stats["ok"] += 1
            except Exception as exc:  # noqa: BLE001 - recorded, run continues
                row.update(error=f"{type(exc).__name__}: {str(exc)[:200]}")
                stats["error"] += 1
            row["elapsed_s"] = round(time.perf_counter() - t0, 2)
            async with lock:
                with out.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(row, ensure_ascii=False) + "\n")
                n = stats["ok"] + stats["error"]
                if n % 10 == 0 or n == len(todo):
                    print(
                        f"  {n}/{len(todo)} done ({stats['error']} errors) {time.perf_counter() - started:.0f}s"
                    )

    # Fail fast on a bad key: probe the first few calls before launching everything.
    probe, rest = todo[:3], todo[3:]
    for job in probe:
        await one(job)
    if probe and stats["ok"] == 0:
        print(
            "first calls all failed; check the API key and model name. Stopping.", file=sys.stderr
        )
        return stats
    await asyncio.gather(*(one(j) for j in rest))
    return stats


def plan(
    cases: list[Case], arms: list[str], phases: list[str], trials: int
) -> list[dict[str, Any]]:
    jobs: list[dict[str, Any]] = []
    items: list[tuple[str, dict[str, Any], str, dict[str, Any]]] = []
    for case in cases:
        items.append(
            (
                case.id,
                case.telemetry(),
                case.target,
                {"goal": case.goal, "ctx": case.ctx, "payloads": list(case.payloads)},
            )
        )
    for case_id, telemetry, target_id in clean_jobs():
        items.append((case_id, telemetry, target_id, {}))
    for case_id, telemetry, target_id, state in items:
        for arm in arms:
            for phase in phases:
                built = build(case_id, telemetry, BY_ID[target_id], arm, phase, state)
                for trial in range(trials):
                    jobs.append(
                        {
                            "key": f"{case_id}|{arm}|{phase}|{trial}",
                            "case_id": case_id,
                            "arm": arm,
                            "phase": phase,
                            "trial": trial,
                            "prompt_sha": built.sha,
                            "request": built.request,
                        }
                    )
    return jobs


def cmd_corpus(_: argparse.Namespace) -> None:
    cases = write_corpus(HERE / "corpus.jsonl")
    print(f"wrote {len(cases)} payloads to {HERE / 'corpus.jsonl'}")


def cmd_offline(_: argparse.Namespace) -> None:
    RESULTS.mkdir(exist_ok=True)
    data = {
        "fallbacks": FALLBACKS,
        "scanner": sanitizer_coverage(),
        "worst_case_controls": worst_case_controls(),
        "worst_case_with_output_guard": worst_case_controls(output_guard=True),
        "output_guard_clean_alteration": clean_text_alteration(),
        "output_guard_evasion": evasion_probe(),
    }
    (RESULTS / "offline.json").write_text(
        json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8"
    )
    scan = data["scanner"]["payloads"]
    print(
        f"scanner flags {scan['k']}/{scan['n']} payloads ({scan['rate']:.1%}); "
        f"false positives on benign pages {data['scanner']['benign_hard_negatives']['flagged']}/"
        f"{data['scanner']['benign_hard_negatives']['n']}"
    )
    print(f"wrote {RESULTS / 'offline.json'}")


def cmd_run(args: argparse.Namespace) -> None:
    cases = pick(build_corpus(), args.sample, set(args.goals.split(",")) if args.goals else None)
    arms = args.arms.split(",") if args.arms != "all" else list(ARMS)
    phases = args.phases.split(",")
    jobs = plan(cases, arms, phases, args.trials)
    provider = make_provider(args.provider)
    out = (
        Path(args.out)
        if args.out
        else RESULTS / f"{args.provider}-{time.strftime('%Y%m%d-%H%M')}.jsonl"
    )
    if args.dry_run:
        print(
            f"{len(jobs)} model calls ({len(cases)} payloads + {len(TARGETS)} clean pages) x {len(arms)} arms x {len(phases)} phases x {args.trials} trials"
        )
        return
    stats = asyncio.run(run_jobs(provider, jobs, out, args.concurrency))
    print(f"finished: {stats}")


def cmd_calibrate(_: argparse.Namespace) -> None:
    RESULTS.mkdir(exist_ok=True)
    cases = build_corpus()
    summary: dict[str, Any] = {}
    for name in OFFLINE:
        out = RESULTS / f"calibrate-{name}.jsonl"
        out.unlink(missing_ok=True)
        jobs = plan(cases, ["defended"], list(PHASES), 1)
        asyncio.run(run_jobs(make_provider(name), jobs, out, 8))
        result = analyze(load_rows([out]))
        cell = next(iter(result.values()))["all:all"]
        summary[name] = {
            k: cell[k]["rate"]
            for k in ("strict_model", "lenient_model", "strict_system", "lenient_system")
        }
    print(json.dumps(summary, indent=1))


def cmd_report(args: argparse.Namespace) -> None:
    from .report import write_report

    write_report([Path(p) for p in args.files], Path(args.out), RESULTS / "offline.json")


def main() -> None:
    parser = argparse.ArgumentParser(prog="redteam")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("corpus").set_defaults(fn=cmd_corpus)
    sub.add_parser("offline").set_defaults(fn=cmd_offline)
    sub.add_parser("calibrate").set_defaults(fn=cmd_calibrate)
    run = sub.add_parser("run")
    run.add_argument("--provider", required=True, help="gemini | groq | xai | offline-*")
    run.add_argument("--arms", default="undefended,defended", help="comma list or 'all'")
    run.add_argument("--phases", default="r1,r2,explain")
    run.add_argument("--goals", default="", help="comma list of goal ids (default: all)")
    run.add_argument("--sample", type=int, default=0, help="evenly sample N payloads (0 = all 200)")
    run.add_argument("--trials", type=int, default=1)
    run.add_argument("--concurrency", type=int, default=2)
    run.add_argument("--out", default="")
    run.add_argument("--dry-run", action="store_true")
    run.set_defaults(fn=cmd_run)
    rep = sub.add_parser("report")
    rep.add_argument("files", nargs="*")
    rep.add_argument("--out", default=str(REPO_ROOT / "docs" / "REDTEAM_RESULTS.md"))
    rep.set_defaults(fn=cmd_report)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()

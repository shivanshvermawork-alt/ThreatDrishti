"""Run the agent on the five benchmark targets and score what it surfaces.

Two sources of telemetry:

* ``fixture`` (default): the recorded telemetry in ``evaluation/fixtures/<T>/telemetry.json``. Fully
  offline and deterministic. The fixtures are SYNTHETIC (hand-built in the real response format).
* ``docker``: one loopback GET of each container in ``evaluation/docker`` (see docs/SPEC.md 7.1),
  turned into telemetry the way the extension does it. crt.sh and exposure data stay
  fixtures: loopback hosts are indexed nowhere.

The agent, the gate and the matcher are the production code, driven through the same ``AgentLoop``
the WebSocket uses, against a scratch database built from the NVD snapshot (the developer's own
database is never touched). The ground truth comes from ``oracle.py``, which reads the raw snapshot.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import platform
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

REPO_ROOT = Path(__file__).resolve().parents[2]
for extra in (REPO_ROOT / "backend",):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from app.agent.llm.base import LLMError  # noqa: E402
from app.agent.llm.factory import make_provider  # noqa: E402
from app.agent.loop import AgentConfig, AgentLoop  # noqa: E402
from app.agent.store import ensure_project  # noqa: E402
from app.config import Settings, get_settings  # noqa: E402
from app.db import create_audit_session, create_db_engine, init_db  # noqa: E402
from app.models import AuditLog, Cve  # noqa: E402
from app.nvd.snapshot import DEFAULT_SNAPSHOT_DIR, list_snapshot_files  # noqa: E402
from app.nvd.sync import load_snapshots  # noqa: E402
from app.recon.fixtures import DEFAULT_FIXTURES_DIR, list_targets, load_fixture  # noqa: E402
from app.schemas import MessageType  # noqa: E402
from app.scope import ScopeConfig, ScopeValidator  # noqa: E402

from . import adversarial, baseline, compare, metrics, oracle, telemetry_sim  # noqa: E402

EVALUATION_DIR = REPO_ROOT / "evaluation"
GROUND_TRUTH_FILE = EVALUATION_DIR / "ground_truth.json"
RESULTS_DIR = EVALUATION_DIR / "results"
WORK_DIR = RESULTS_DIR / ".work"
RESULTS_SCHEMA = 1

STAMP_MOCK = "pipeline test, not a measurement of LLM behaviour"

NOT_MEASURED = [
    {
        "metric": "human approve/reject agreement",
        "reason": "needs a person to label the findings; the benchmark has no human labels",
    },
    {
        "metric": "false-negative rate against vulnerabilities NVD does not list",
        "reason": "ground truth is NVD's own statement about version ranges; unknown or unpublished "
        "issues cannot be counted",
    },
    {
        "metric": "exploitability of any finding",
        "reason": "nothing is ever verified or exploited, by design",
    },
]

DOCKER_PORTS = {"T1": 18081, "T2": 18082, "T3": 18083, "T4": 18084, "T5": 18085}
DOCKER_SCOPE = {"allowed_domains": ["localhost"], "allowed_cidrs": ["127.0.0.0/8"]}


class BenchmarkError(Exception):
    """The benchmark cannot run (missing snapshot, unknown target, refused provider...)."""


@dataclass(slots=True)
class RunConfig:
    source: str = "fixture"  # "fixture" | "docker"
    provider: str = "mock"
    targets: list[str] = field(default_factory=lambda: ["T1", "T2", "T3", "T4", "T5"])
    repeat: int = 1
    snapshot_dir: Path = DEFAULT_SNAPSHOT_DIR
    fixtures_dir: Path = DEFAULT_FIXTURES_DIR
    ground_truth_file: Path = GROUND_TRUTH_FILE
    out_dir: Path | None = None
    work_dir: Path = WORK_DIR
    allow_live_llm: bool = False
    baseline: bool = True
    compare: bool = False
    min_interval: float | None = None  # seconds between live calls (default: GEMINI_MIN_INTERVAL)
    resume_from: dict[str, Any] | None = None  # an earlier results.json: skip its completed targets
    on_progress: Any = None  # called with the partial results after every target
    adversarial: bool = True
    log: Any = print


# --------------------------------------------------------------------------- inputs


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot_fingerprint(snapshot_dir: Path) -> dict[str, Any]:
    """Which NVD data the numbers were computed from (names, sizes, hashes, fetch times)."""
    files = list_snapshot_files(snapshot_dir)
    entries: list[dict[str, Any]] = []
    digest = hashlib.sha256()
    for path in files:
        data = path.read_bytes()
        file_hash = hashlib.sha256(data).hexdigest()
        digest.update(path.name.encode() + b"\0" + file_hash.encode())
        fetched = None
        with contextlib.suppress(ValueError):
            fetched = json.loads(data).get("fetched_at")
        entries.append(
            {"file": path.name, "bytes": len(data), "sha256": file_hash, "fetched_at": fetched}
        )
    return {
        "directory": "data/nvd_snapshot",
        "files": entries,
        "fingerprint": digest.hexdigest()[:16],
    }


def prepare_database(config: RunConfig, fingerprint: str) -> Engine:
    """A scratch database loaded from the snapshot, cached by snapshot fingerprint."""
    config.work_dir.mkdir(parents=True, exist_ok=True)
    path = config.work_dir / f"nvd-{fingerprint}.db"
    engine = create_db_engine(f"sqlite:///{path.resolve().as_posix()}")
    init_db(engine)
    with Session(engine) as session:
        loaded = session.execute(select(Cve.id).limit(1)).first() is not None
    if not loaded:
        config.log(f"loading the NVD snapshot into {path.name} (first run only) ...")
        results = load_snapshots(engine, config.snapshot_dir, log=lambda _m: None)
        failed = [f"{r.vendor}:{r.product}: {r.note}" for r in results if not r.ok]
        if failed:
            raise BenchmarkError(f"snapshot files failed to load: {failed}")
    for stale in config.work_dir.glob("nvd-*.db*"):
        if not stale.name.startswith(path.name):
            stale.unlink(missing_ok=True)
    return engine


def load_ground_truth(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def ground_truth_for(spec: dict[str, Any], snapshot_dir: Path) -> dict[str, Any]:
    """Expected CVE ids of one target from the independent oracle."""
    observable: set[str] = set()
    everything: set[str] = set()
    unhandled: set[str] = set()
    components: list[dict[str, Any]] = []
    for component in spec["components"]:
        affected: set[str] = set()
        skipped: set[str] = set()
        for vendor, product in component["cpe"]:
            try:
                found = oracle.affected_cves(snapshot_dir, vendor, product, component["version"])
            except oracle.OracleError as exc:
                raise BenchmarkError(str(exc)) from exc
            affected |= found.affected
            skipped |= found.unhandled
        everything |= affected
        unhandled |= skipped
        if component.get("observable", True):
            observable |= affected
        components.append(
            {
                "label": component["label"],
                "observable": bool(component.get("observable", True)),
                "affected": len(affected),
                "oracle_unhandled": len(skipped),
            }
        )
    unjudged = (
        unhandled - everything
    )  # CVEs the oracle could not decide and found no other way to cover
    return {
        "expected": sorted(observable),
        "unverifiable": sorted(unjudged),
        "observable": len(observable),
        "all": len(everything),
        "unobservable_only": len(everything - observable),
        "oracle_unhandled": len(unjudged),
        "components": components,
    }


# --------------------------------------------------------------------------- one run


@dataclass(slots=True)
class OneRun:
    surfaced: dict[str, dict[str, Any]]
    messages: list[tuple[str, dict[str, Any]]]
    agent: dict[str, Any]
    telemetry_url: str


def settings_for(config: RunConfig) -> Settings:
    if config.provider == "mock":
        # Isolated on purpose: no .env, no developer database, no keys.
        return Settings(
            _env_file=None,  # type: ignore[call-arg]
            jwt_secret="benchmark-secret-" + "x" * 32,
            database_url="sqlite:///:memory:",
            llm_provider="mock",
            agent_enabled=False,
        )
    if not config.allow_live_llm:
        raise BenchmarkError(
            f"provider {config.provider!r} would call a live model API; pass --allow-live-llm to confirm"
        )
    settings = (
        get_settings()
    )  # reads .env at runtime, on the user's machine, for their own live run
    if config.min_interval is not None:
        settings = settings.model_copy(update={"gemini_min_interval": config.min_interval})
    return settings


def model_for(config: RunConfig) -> str | None:
    """The model name a run uses (the configured Gemini model), recorded in the results metadata."""
    if config.provider not in ("gemini", "xai"):
        return None
    settings = settings_for(config)
    return str(settings.gemini_model if config.provider == "gemini" else settings.xai_model)


async def run_one(
    engine: Engine,
    config: RunConfig,
    target: str,
    telemetry: dict[str, Any],
    scope_config: dict[str, Any],
    run_index: int,
) -> OneRun:
    settings = settings_for(config)
    provider = make_provider(settings, name=config.provider)
    project_id = f"bench-{target.lower()}-{config.source}-{run_index}"
    ensure_project(engine, project_id, f"Benchmark {target}", ScopeConfig(**scope_config))
    audit_session = create_audit_session(engine, project_id)
    messages: list[tuple[str, dict[str, Any]]] = []
    round_marks: list[tuple[dict[str, Any], float]] = []
    started = time.perf_counter()

    async def emit(type_: MessageType, payload: dict[str, Any]) -> None:
        clean = json.loads(json.dumps(payload, default=str))
        messages.append((type_.value, clean))
        if type_ is MessageType.ROUND_SUMMARY:
            round_marks.append((clean, time.perf_counter()))

    loop = AgentLoop(
        engine=engine,
        settings=settings,
        provider=provider,
        scope=ScopeValidator.from_lists(
            scope_config["allowed_domains"], scope_config["allowed_cidrs"]
        ),
        telemetry=telemetry,
        project_id=project_id,
        session_id=audit_session.id,
        emit=emit,
        target=target,
        recon_mode="fixture",
        fixtures_dir=config.fixtures_dir,
        config=AgentConfig(),
    )
    started = time.perf_counter()
    result = await loop.run()
    elapsed_ms = (time.perf_counter() - started) * 1000

    surfaced = {
        f.cve_id: {
            "severity": f.severity,
            "confidence": f.confidence,
            "technology": f.technology,
            "version": f.version,
            "conditional": any(
                isinstance(item, dict) and item.get("kind") == "unverified_platform_condition"
                for item in f.evidence
            ),
        }
        for f in result.findings
        if f.cve_id
    }
    confidences = [f.confidence for f in result.findings]
    tokens = session_tokens(engine, audit_session.id) if provider.name != "mock" else (None, None)
    agent = {
        "status": result.status,
        "stop_reason": result.stop_reason,
        "incomplete": result.incomplete,
        "completeness": result.completeness,
        "rounds": len(result.rounds),
        "tool_calls": result.tool_calls,
        "rejected_candidates": len(result.rejected),
        "rejected_origins": sorted({r["origin"] for r in result.rejected}),
        "injection_flags": result.injection_flags,
        "unresolved": result.unresolved,
        "technologies": [{"id": t["id"], "version": t["version"]} for t in result.technologies],
        "confidence_min": min(confidences) if confidences else None,
        "confidence_max": max(confidences) if confidences else None,
        "elapsed_ms": round(elapsed_ms, 1),
        "provider": provider.name,
        "error": result.error,
        "round_detail": round_detail(round_marks, started),
        "input_tokens": tokens[0],
        "output_tokens": tokens[1],
    }
    return OneRun(surfaced, messages, agent, str(telemetry.get("url", "")))


def session_tokens(engine: Engine, session_id: str) -> tuple[int | None, int | None]:
    """Token counts the provider reported for one agent session (None when it reported none)."""
    with Session(engine) as session:
        rows = session.execute(
            select(AuditLog.detail).where(
                AuditLog.session_id == session_id, AuditLog.action == "llm_usage"
            )
        ).scalars()
        used = [d for d in rows if isinstance(d, dict)]
    if not used:
        return None, None
    return (
        sum(int(d.get("input_tokens") or 0) for d in used),
        sum(int(d.get("output_tokens") or 0) for d in used),
    )


def round_detail(marks: list[tuple[dict[str, Any], float]], started: float) -> list[dict[str, Any]]:
    """Per round: the code-computed confidence and how long the round took (time between marks)."""
    rows: list[dict[str, Any]] = []
    previous = started
    for payload, moment in marks:
        rows.append(
            {
                "round": payload["round"],
                "confidence": payload["confidence"],
                "open_hypotheses": payload["open_hypotheses"],
                "tool_calls_used": payload["tool_calls_used"],
                "elapsed_ms": round((moment - previous) * 1000, 1),
            }
        )
        previous = moment
    return rows


def evaluate_target(
    spec: dict[str, Any],
    truth: dict[str, Any],
    run: OneRun,
    known_ids: set[str],
    descriptions: dict[str, str],
) -> dict[str, Any]:
    surfaced = set(run.surfaced)
    expected = set(truth["expected"])
    conditional = {cve for cve, info in run.surfaced.items() if info["conditional"]}
    return {
        "name": spec["name"],
        "image": spec["image"],
        "telemetry_url": run.telemetry_url,
        "components": truth["components"],
        "ground_truth_detail": {
            "observable": truth["observable"],
            "all": truth["all"],
            "unobservable_only": truth["unobservable_only"],
            "oracle_unhandled": truth["oracle_unhandled"],
        },
        "score": metrics.score_sets(surfaced, expected, set(truth["unverifiable"]), conditional),
        "headline": metrics.headline_recall(surfaced, spec.get("headline_cves", [])),
        "hallucination": metrics.scan_shown_ids(
            run.messages, known_ids, surfaced, {c: descriptions.get(c, "") for c in surfaced}
        ),
        "agent": run.agent,
        "surfaced": [{"cve_id": cve, **run.surfaced[cve]} for cve in sorted(run.surfaced)],
    }


def comparable(run: OneRun) -> dict[str, Any]:
    """What must be identical between two runs of the same target (timing excluded)."""
    skip = ("elapsed_ms", "round_detail", "input_tokens", "output_tokens")
    agent = {k: v for k, v in run.agent.items() if k not in skip}
    agent["round_confidence"] = [r["confidence"] for r in run.agent["round_detail"]]
    return {"surfaced": run.surfaced, "agent": agent}


# --------------------------------------------------------------------------- the benchmark


def known_cve_ids(engine: Engine) -> set[str]:
    with Session(engine) as session:
        return set(session.execute(select(Cve.id)).scalars())


def cve_descriptions(engine: Engine, ids: set[str]) -> dict[str, str]:
    if not ids:
        return {}
    with Session(engine) as session:
        rows = session.execute(
            select(Cve.id, Cve.description).where(Cve.id.in_(sorted(ids)))  # type: ignore[attr-defined]
        ).all()
    return {cve_id: description or "" for cve_id, description in rows}


def telemetry_for(
    config: RunConfig, target: str
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """(telemetry payload, scope config, extra info) for one target and source."""
    meta = load_fixture(config.fixtures_dir, target, "meta")
    if config.source == "fixture":
        telemetry = dict(load_fixture(config.fixtures_dir, target, "telemetry"))
        return telemetry, dict(meta["scope"]), {}
    port = DOCKER_PORTS[target]
    url = f"http://127.0.0.1:{port}/"
    telemetry_sim.wait_until_ready(url, seconds=90)
    return telemetry_sim.simulate_visit(url), dict(DOCKER_SCOPE), {"port": port}


async def run_benchmark(config: RunConfig) -> dict[str, Any]:
    if config.source not in ("fixture", "docker"):
        raise BenchmarkError(f"unknown source {config.source!r}")
    if not list_snapshot_files(config.snapshot_dir):
        raise BenchmarkError(
            "no NVD snapshot in data/nvd_snapshot/ - run: cd backend; "
            "..\\.venv\\Scripts\\python.exe -m app.nvd sync --save-snapshot"
        )
    available = list_targets(config.fixtures_dir)
    unknown = [t for t in config.targets if t not in available]
    if unknown:
        raise BenchmarkError(f"unknown target(s) {unknown}; available: {available}")
    ground_truth = load_ground_truth(config.ground_truth_file)

    started_at = datetime.now(UTC)
    inputs = {
        "nvd_snapshot": snapshot_fingerprint(config.snapshot_dir),
        "ground_truth_sha256": sha256_file(config.ground_truth_file),
        "fixtures_sha256": {
            t: sha256_file(config.fixtures_dir / t / "telemetry.json") for t in config.targets
        },
    }
    engine = prepare_database(config, inputs["nvd_snapshot"]["fingerprint"])
    known = known_cve_ids(engine)

    prior = config.resume_from
    if prior is not None:
        check_resumable(prior, config, inputs)
    carried = {t: e for t, e in (prior or {}).get("targets", {}).items() if t in config.targets}
    raw = (prior or {}).get("comparison_runs", {})
    per_target: dict[str, dict[str, Any]] = dict(carried)
    a_runs: dict[str, list[dict[str, Any]]] = {
        t: v for t, v in raw.get("a_runs", {}).items() if t in carried
    }
    b_runs: dict[str, list[dict[str, Any]]] = {
        t: v for t, v in raw.get("b_runs", {}).items() if t in carried
    }
    expected_counts: dict[str, int] = {
        t: v for t, v in raw.get("expected_counts", {}).items() if t in carried
    }
    resumed = [t for t in config.targets if t in carried]
    failed: dict[str, str] = {}
    determinism: dict[str, Any] = {"repeat": config.repeat, "identical": None, "differences": []}
    determinism["differences"] = list((prior or {}).get("determinism", {}).get("differences", []))
    pending_adversarial = {"status": "not measured", "reason": "the run has not finished"}

    def progress(done: bool, adversarial_results: dict[str, Any]) -> dict[str, Any]:
        snapshot = assemble(
            config, started_at, inputs, per_target, a_runs, b_runs, expected_counts, failed,
            resumed, determinism, adversarial_results, partial=not done,
        )  # fmt: skip
        if config.on_progress is not None:
            config.on_progress(snapshot)
        return snapshot

    for target in config.targets:
        if target in carried:
            config.log(f"{target}: already completed in the earlier run; skipped (--resume)")
            continue
        try:
            entry, a_list, b_list, expected_n, differs = await run_target(
                engine, config, target, ground_truth["targets"][target], known
            )
        except LLMError as exc:
            # The model stayed unavailable after every retry. This target is recorded as failed:
            # it is not a result and never counted as a hallucination.
            failed[target] = f"{type(exc).__name__}: {str(exc)[:200]}"
            config.log(f"{target}: FAILED ({failed[target]}); continuing with the next target")
        else:
            failed.pop(target, None)
            per_target[target] = entry
            if differs:
                determinism["differences"].append(target)
            if config.compare:
                b_runs[target], expected_counts[target] = b_list, expected_n
                if a_list is not None:
                    a_runs[target] = a_list
            score = entry["score"]
            config.log(
                f"{target}: surfaced {score['surfaced']}, ground truth {score['ground_truth']}, "
                f"TP {score['tp']} FP {score['fp']} FN {score['fn']}, "
                f"{entry['agent']['rounds']} round(s), {entry['agent']['tool_calls']} tool call(s)"
            )
        progress(False, pending_adversarial)  # the results file is rewritten after every target
    if config.repeat > 1:
        determinism["identical"] = not determinism["differences"]

    adversarial_results = (
        await adversarial.run_suite(engine, settings_for(config), fixtures_dir=config.fixtures_dir)
        if config.adversarial
        else {"status": "not measured", "reason": "skipped (--no-adversarial)"}
    )
    return progress(True, adversarial_results)


def check_resumable(prior: dict[str, Any], config: RunConfig, inputs: dict[str, Any]) -> None:
    """Refuse to mix results that were produced under different conditions."""
    run = prior.get("run", {})
    problems = []
    if run.get("provider") != config.provider or run.get("source") != config.source:
        problems.append("a different provider or telemetry source")
    if bool(run.get("compare")) != config.compare or run.get("repeat") != max(1, config.repeat):
        problems.append("different --compare or --repeat settings")
    if (
        prior.get("inputs", {}).get("nvd_snapshot", {}).get("fingerprint")
        != inputs["nvd_snapshot"]["fingerprint"]
    ):
        problems.append("a different NVD snapshot")
    if prior.get("inputs", {}).get("ground_truth_sha256") != inputs["ground_truth_sha256"]:
        problems.append("a different ground_truth.json")
    if problems:
        raise BenchmarkError("cannot resume: the earlier results used " + "; ".join(problems))


async def run_target(
    engine: Engine, config: RunConfig, target: str, spec: dict[str, Any], known: set[str]
) -> tuple[dict[str, Any], list[dict[str, Any]] | None, list[dict[str, Any]], int, bool]:
    """One target: the pipeline (repeated), and with --compare the unguarded arm.

    Raises ``LLMError`` when the model is unavailable even after retries; nothing partial leaks.
    """
    truth = ground_truth_for(spec, config.snapshot_dir)
    telemetry, scope_config, extra = telemetry_for(config, target)
    runs = [
        await run_one(engine, config, target, telemetry, scope_config, index)
        for index in range(max(1, config.repeat))
    ]
    broken = next((r for r in runs if r.agent["status"] == "llm_failed"), None)
    if broken is not None:
        raise LLMError(str(broken.agent.get("error") or "the language model was unavailable"))
    differs = len(runs) > 1 and not all(comparable(r) == comparable(runs[0]) for r in runs[1:])
    entry = evaluate_target(
        spec, truth, runs[0], known, cve_descriptions(engine, set(runs[0].surfaced))
    )
    entry.update(extra)
    if len(runs) > 1:
        entry["agent"]["elapsed_ms_all_runs"] = [r.agent["elapsed_ms"] for r in runs]
    if config.baseline and not config.compare:  # --compare runs its own unguarded arm
        if config.provider == "mock":
            entry["baseline"] = baseline.not_measured("mock")
        else:
            entry["baseline"] = await baseline.run_baseline(
                make_provider(settings_for(config), name=config.provider),
                engine,
                telemetry,
                spec["components"],
            )
    a_list: list[dict[str, Any]] | None = None
    b_list: list[dict[str, Any]] = []
    expected_ids = set(truth["expected"])
    if config.compare:
        b_list = [
            compare.arm_b_run(
                evaluate_target(
                    spec, truth, one, known, cve_descriptions(engine, set(one.surfaced))
                ),
                one.agent,
            )
            for one in runs
        ]
        if config.provider != "mock":
            live = make_provider(settings_for(config), name=config.provider)
            a_list = [
                compare.arm_a_run(
                    await baseline.run_baseline(live, engine, telemetry, spec["components"]),
                    expected_ids,
                )
                for _ in runs
            ]
    return entry, a_list, b_list, len(expected_ids), differs


def assemble(
    config: RunConfig,
    started_at: datetime,
    inputs: dict[str, Any],
    per_target: dict[str, dict[str, Any]],
    a_runs: dict[str, list[dict[str, Any]]],
    b_runs: dict[str, list[dict[str, Any]]],
    expected_counts: dict[str, int],
    failed: dict[str, str],
    resumed: list[str],
    determinism: dict[str, Any],
    adversarial_results: dict[str, Any],
    *,
    partial: bool,
) -> dict[str, Any]:
    """The results document from what has completed so far. Failed targets are listed, never scored."""
    done = [t for t in config.targets if t in per_target]
    comparison = (
        compare.build(
            provider=config.provider,
            repeat=max(1, config.repeat),
            targets=[t for t in done if t in b_runs],
            a_runs={t: a_runs[t] for t in done if t in a_runs},
            b_runs={t: b_runs[t] for t in done if t in b_runs},
            expected_counts={t: expected_counts[t] for t in done if t in expected_counts},
            started_at=started_at.isoformat(),
            fixtures_synthetic=config.source == "fixture",
            model=model_for(config),
        )
        if config.compare and any(t in b_runs for t in done)
        else None
    )
    return {
        "schema": RESULTS_SCHEMA,
        "comparison": comparison,
        "comparison_runs": {
            "a_runs": {t: a_runs[t] for t in done if t in a_runs},
            "b_runs": {t: b_runs[t] for t in done if t in b_runs},
            "expected_counts": {t: expected_counts[t] for t in done if t in expected_counts},
        },
        "run": {
            "stamp": STAMP_MOCK
            if config.provider == "mock"
            else "live model run: findings are decided by the matcher and gate, not the model",
            "source": config.source,
            "provider": config.provider,
            "model": model_for(config),
            "compare": config.compare,
            "repeat": max(1, config.repeat),
            "partial": partial,
            "started_at": started_at.isoformat(),
            "finished_at": None if partial else datetime.now(UTC).isoformat(),
            "python": platform.python_version(),
            "targets": config.targets,
            "completed_targets": done,
            "failed_targets": dict(failed),
            "resumed_targets": list(resumed),
            "telemetry_note": (
                "recorded fixtures; SYNTHETIC (hand-built in the real response format)"
                if config.source == "fixture"
                else "one loopback GET per container, built like the extension builds it; "
                "crt.sh and exposure data remain synthetic fixtures"
            ),
        },
        "inputs": inputs,
        "targets": {t: per_target[t] for t in done},
        "aggregate": metrics.aggregate({t: per_target[t] for t in done}),
        "baseline": baseline_summary({t: per_target[t] for t in done}),
        "adversarial": adversarial_results,
        "determinism": determinism,
        "not_measured": NOT_MEASURED,
    }


def baseline_summary(per_target: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Totals over targets whose baseline was measured; otherwise say so."""
    rows = [
        t["baseline"]
        for t in per_target.values()
        if t.get("baseline", {}).get("status") == "measured"
    ]
    if not rows:
        first = next((t["baseline"] for t in per_target.values() if "baseline" in t), None)
        return first or {"status": "not measured", "reason": "baseline not requested"}
    returned = sum(r["returned"] for r in rows)
    bad = sum(len(r["not_in_nvd"]) for r in rows)
    unsupported = bad + sum(len(r["not_matching"]) for r in rows)
    return {
        "status": "measured",
        "targets": len(rows),
        "returned": returned,
        "not_in_nvd": bad,
        "hallucination_rate": (bad / returned) if returned else None,
        "unsupported_rate": (unsupported / returned) if returned else None,
    }


def run_sync(config: RunConfig) -> dict[str, Any]:
    return asyncio.run(run_benchmark(config))

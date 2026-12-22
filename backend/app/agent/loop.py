"""The ReAct loop: Reason -> Act -> Observe, bounded and gated (docs/SPEC.md sections 1, 5, 6).

What the model controls: a thought, which whitelisted tools to try next, and explanation text.
What the code controls (everything else):

* **tools**: every call goes through ``ToolRegistry.call`` (schema + scope). A name that is not on
  the whitelist is refused and audit-logged; at most 4 calls per round and 20 per session run.
* **arguments**: ``fingerprint_technologies`` always runs on the telemetry that really arrived (the
  model cannot invent evidence); ``nvd_cve_search`` only accepts vendor/product/version tuples that
  code derived from evidence (``RunState.observed_products``).
* **stopping**: the loop ends when every hypothesis is resolved (converged) or after 5 rounds. The
  model's own ``done`` only matters when it has nothing left to request.
* **confidence**: computed by ``confidence.py``; the model is never asked for it.
* **CVEs**: findings are built from the database through the gate (``grounding/gate.py``). CVE ids
  the model mentions that fail the gate are scrubbed from its text and logged as
  ``rejected_candidate``.
* **audit**: every step appends to the append-only ``audit_log``.

Nothing in this module sends a packet anywhere: it calls tools (which are read-only and
egress-guarded) and an injected LLM provider.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import anyio
from sqlalchemy import Engine
from sqlmodel import Session

from app.agent.cards import KIND_NVD_RULE, KIND_OBSERVATION, KIND_RISK, card_details
from app.agent.confidence import (
    STOP_THRESHOLD,
    Indicators,
    breakdown,
    can_be_cve_finding,
    compute_confidence,
    reaches_threshold,
)
from app.agent.llm.base import (
    AgentStep,
    Explanation,
    LLMError,
    LLMOutputError,
    LLMProvider,
    LLMRequest,
    parse_step,
)
from app.agent.output_guard import GuardOutcome, guard_text, make_context
from app.agent.prompts import EXPLAIN_NOTE, build_system, dump
from app.agent.sanitizer import fence, prepare_untrusted
from app.agent.state import ExposureView, NvdResult, RunState, Tech
from app.agent.store import create_finding
from app.config import Settings
from app.db import run_db, write_audit
from app.grounding.cpe_matcher import normalize_token
from app.grounding.fixed_in import DISTRO_CAVEAT, build_range_bar, derive_fixed_in
from app.grounding.gate import (
    Candidate,
    GateOutcome,
    audit_rejections,
    extract_cve_ids,
    gate_candidates,
    scrub_unverified_ids,
)
from app.grounding.nvd_lookup import sync_state
from app.models import FINDING_PENDING, Finding, new_id
from app.recon.fixtures import DEFAULT_FIXTURES_DIR
from app.risk.lookup import EPSS_EXPLAINER, KEV_EXPLAINER, no_data, risk_for
from app.schemas import MessageType
from app.scope import OutOfScopeError, ScopeValidator
from app.security import sanitize_telemetry
from app.tools.registry import ToolInputError, ToolRegistry, UnknownToolError, get_registry
from app.tools.runtime import ToolRuntime, use_runtime

logger = logging.getLogger("threatdrishti.agent")

Emit = Callable[[MessageType, dict[str, Any]], Awaitable[None]]

TELEMETRY_KEYS = ("url", "headers", "script_urls", "dom_markers", "cookie_names")
MAX_STREAM_CHARS = 40_000
MAX_NVD_PAGES = 200


@dataclass(frozen=True, slots=True)
class AgentConfig:
    max_rounds: int = 5
    max_calls_per_round: int = 4
    max_calls_per_session: int = 20
    stop_threshold: float = STOP_THRESHOLD
    tool_timeout_s: float = 90.0
    # A safety valve only. A run that ever reaches it is marked incomplete (never silently cut).
    max_findings: int = 10_000
    # Internal page size for nvd_cve_search. The loop pages until it has every match; the model
    # cannot influence how many CVEs are retrieved.
    nvd_page_size: int = 1000


@dataclass(slots=True)
class RoundSummary:
    round: int
    thought: str
    calls: list[dict[str, Any]]
    confidence: float | None
    open_hypotheses: int
    stop: str | None = None


@dataclass(slots=True)
class AgentRunResult:
    status: str  # "completed" | "refused" | "llm_failed"
    stop_reason: str
    rounds: list[RoundSummary] = field(default_factory=list)
    technologies: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    rejected: list[dict[str, str]] = field(default_factory=list)
    # Per (product, version) looked up: matcher total vs findings created. ``incomplete`` is true
    # when any of them disagrees (a bug or a safety cap, never the model's choice).
    completeness: list[dict[str, Any]] = field(default_factory=list)
    incomplete: bool = False
    injection_flags: int = 0
    guard_removals: int = 0
    tool_calls: int = 0
    error: str | None = None


# ----------------------------------------------------------------------------- helpers


def shrink(value: Any, max_chars: int = MAX_STREAM_CHARS) -> Any:
    """JSON-safe copy for streaming; long lists are cut so one frame never gets huge."""
    safe = json.loads(json.dumps(value, default=str))
    if len(json.dumps(safe)) <= max_chars:
        return safe

    def cut(node: Any, limit: int) -> Any:
        if isinstance(node, list):
            kept = [cut(n, limit) for n in node[:limit]]
            if len(node) > limit:
                kept.append({"_truncated": len(node) - limit})
            return kept
        if isinstance(node, dict):
            return {k: cut(v, limit) for k, v in node.items()}
        if isinstance(node, str) and len(node) > 500:
            return node[:500] + "...[truncated]"
        return node

    for limit in (25, 10, 3):
        trimmed = cut(safe, limit)
        if len(json.dumps(trimmed)) <= max_chars:
            return trimmed
    return {"_truncated": True}


def _canonical(name: str, args: dict[str, Any]) -> str:
    return name + json.dumps(args, sort_keys=True, default=str)


@dataclass(slots=True)
class _Call:
    call_id: str
    tool: str
    arguments: dict[str, Any]
    status: str  # ok | error | refused
    reason: str | None = None
    result: dict[str, Any] | None = None


# ----------------------------------------------------------------------------- the loop


class AgentLoop:
    def __init__(
        self,
        *,
        engine: Engine,
        settings: Settings,
        provider: LLMProvider,
        scope: ScopeValidator,
        telemetry: dict[str, Any],
        project_id: str,
        session_id: str,
        emit: Emit | None = None,
        target: str | None = None,
        registry: ToolRegistry | None = None,
        config: AgentConfig | None = None,
        recon_mode: str | None = None,
        fixtures_dir: Path | None = None,
    ) -> None:
        self.engine = engine
        self.settings = settings
        self.provider = provider
        self.scope = scope
        self.project_id = project_id
        self.session_id = session_id
        self.target = target
        self.registry = registry or get_registry()
        self.config = config or AgentConfig()
        self.recon_mode = recon_mode or settings.recon_mode
        self.fixtures_dir = fixtures_dir or DEFAULT_FIXTURES_DIR
        self._emit_fn = emit
        self._emit_broken = False

        self.raw_telemetry: dict[str, Any] = sanitize_telemetry(
            {
                k: v
                for k, v in telemetry.items()
                if k in (*TELEMETRY_KEYS, "remote_ip", "status_code")
            }
        )
        self.state = RunState(telemetry=self.raw_telemetry, target=target)
        self.prepared_telemetry: dict[str, Any] = {}
        self._history: list[dict[str, Any]] = []
        self._cache: dict[str, _Call] = {}
        self._calls_total = 0
        self._llm_texts: list[str] = []
        self._flag_count = 0
        self._guard_removals = 0
        self._system = build_system(self.registry.describe())

    # ------------------------------------------------------------------ plumbing

    async def _audit(
        self, action: str, detail: dict[str, Any] | None = None, actor: str = "agent"
    ) -> None:
        await run_db(
            write_audit,
            self.engine,
            actor=actor,
            action=action,
            detail=sanitize_telemetry(detail or {}),
            project_id=self.project_id,
            session_id=self.session_id,
        )

    async def _emit(self, type_: MessageType, payload: dict[str, Any]) -> None:
        if self._emit_fn is None or self._emit_broken:
            return
        try:
            await self._emit_fn(type_, payload)
        except Exception:  # noqa: BLE001 - a dead socket must not abort the audit trail
            logger.warning("streaming failed; continuing without a client", exc_info=True)
            self._emit_broken = True

    async def _flag(self, flags: list[Any], origin: str) -> None:
        for flag in flags:
            self._flag_count += 1
            await self._audit(
                "injection_flagged",
                {
                    "kind": flag.kind,
                    "excerpt": flag.excerpt,
                    "source": flag.source,
                    "origin": origin,
                },
            )

    # ------------------------------------------------------------------ main entry

    async def run(self) -> AgentRunResult:
        url = str(self.raw_telemetry.get("url", ""))
        decision = self.scope.check(url) if url else None
        if decision is None or not decision.allowed:
            reason = decision.reason if decision else "telemetry has no url"
            await self._audit(
                "agent_refused", {"reason": reason, "host": decision.host if decision else None}
            )
            return AgentRunResult(
                "refused", "refused_out_of_scope", error=f"refused to start: {reason}"
            )

        await self._audit("agent_started", {"provider": self.provider.name, "target": self.target})
        await self._emit(
            MessageType.AGENT_STATUS,
            {
                "state": "started",
                "url": url,
                "max_rounds": self.config.max_rounds,
                "provider": self.provider.name,
            },
        )
        prepared = prepare_untrusted(self.raw_telemetry, "telemetry")
        self.prepared_telemetry = prepared.data
        await self._flag(prepared.flags, "telemetry")

        runtime = ToolRuntime(
            engine=self.engine,
            settings=self.settings,
            recon_mode=self.recon_mode,
            fixtures_dir=self.fixtures_dir,
            fixture_target=self.target,
            scope=self.scope,
        )
        result = AgentRunResult("completed", "max_rounds")
        with use_runtime(runtime):
            try:
                stop = await self._rounds(result)
            except asyncio.CancelledError:
                # Kill switch or disconnect: record it, then let the cancellation continue.
                with anyio.CancelScope(shield=True):
                    await self._audit(
                        "agent_cancelled",
                        {"rounds": len(result.rounds), "tool_calls": self._calls_total},
                    )
                raise
            result.stop_reason = stop
            if stop == "llm_failed":
                result.status = "llm_failed"
            await self._finalize(result)
            unresolved = [t.name for t in self.state.open_hypotheses()]
            await self._emit(
                MessageType.AGENT_THOUGHT,
                {
                    "round": len(result.rounds),
                    "text": (
                        f"[system] Run finished ({result.stop_reason}) after {len(result.rounds)} "
                        f"round(s): {len(result.findings)} finding(s) for review, "
                        f"{len(result.rejected)} candidate CVE id(s) rejected by the gate"
                        + (f"; unresolved: {', '.join(unresolved)}" if unresolved else "")
                        + (
                            "; INCOMPLETE: findings do not cover every CVE the matcher returned"
                            if result.incomplete
                            else ""
                        )
                        + "."
                    ),
                },
            )
        result.tool_calls = self._calls_total
        result.injection_flags = self._flag_count
        result.guard_removals = self._guard_removals
        result.technologies = [
            {"id": t.id, "name": t.name, "version": t.version, "confidence": t.confidence}
            for t in self.state.technologies
        ]
        result.unresolved = [t.name for t in self.state.open_hypotheses()]
        await self._emit(
            MessageType.AGENT_STATUS,
            {
                "state": "finished",
                "status": result.status,
                "stop_reason": result.stop_reason,
                "rounds": len(result.rounds),
                "max_rounds": self.config.max_rounds,
                "tool_calls": self._calls_total,
                "findings": len(result.findings),
                "rejected_candidates": len(result.rejected),
                "injection_flags": self._flag_count,
                "guard_removals": self._guard_removals,
                "unresolved": result.unresolved,
                "incomplete": result.incomplete,
                "completeness": result.completeness,
            },
        )
        await self._audit(
            "agent_finished",
            {
                "status": result.status,
                "stop_reason": result.stop_reason,
                "rounds": len(result.rounds),
                "tool_calls": self._calls_total,
                "findings": len(result.findings),
                "rejected_candidates": len(result.rejected),
                "unresolved": result.unresolved,
                "incomplete": result.incomplete,
                "completeness": result.completeness,
            },
        )
        return result

    # ------------------------------------------------------------------ rounds

    async def _rounds(self, result: AgentRunResult) -> str:
        for round_no in range(1, self.config.max_rounds + 1):
            request = self._request(round_no, phase="act")
            try:
                step = await self._ask(request)
            except LLMError as exc:
                await self._audit("llm_failed", {"round": round_no, "error": str(exc)[:300]})
                result.error = f"language model unavailable: {str(exc)[:200]}"
                await self._emit(
                    MessageType.AGENT_THOUGHT,
                    {
                        "round": round_no,
                        "text": "[system] The language model could not be used; stopping safely.",
                    },
                )
                return "llm_failed"

            thought = await self._publish_thought(round_no, step.thought)
            calls = await self._run_actions(step, round_no)
            confidence, open_count = self._confidence_snapshot()
            summary = RoundSummary(
                round_no,
                thought,
                [
                    {
                        "tool": c.tool,
                        "status": c.status,
                        "reason": c.reason,
                        "arguments": c.arguments,
                    }
                    for c in calls
                ],
                confidence,
                open_count,
            )
            result.rounds.append(summary)
            await self._emit(
                MessageType.ROUND_SUMMARY,
                {
                    "round": round_no,
                    "max_rounds": self.config.max_rounds,
                    "confidence": confidence,
                    "open_hypotheses": open_count,
                    "tool_calls_used": self._calls_total,
                    "stop_threshold": self.config.stop_threshold,
                },
            )
            self._history.append(
                {
                    "round": round_no,
                    "thought": thought,
                    "calls": [self._history_entry(c) for c in calls],
                }
            )

            if self.state.fingerprint_done and open_count == 0:
                summary.stop = "converged"
                return "converged"
            if round_no >= self.config.max_rounds:
                summary.stop = "max_rounds"
                return "max_rounds"
            if not step.actions:
                summary.stop = "model_done" if step.done else "model_stopped"
                return summary.stop
        return "max_rounds"  # pragma: no cover - the loop returns above

    async def _ask(self, request: LLMRequest) -> AgentStep:
        """One model call. Malformed output is retried once; a second failure raises."""
        for attempt in (1, 2):
            reply = await self.provider.generate(request)
            if reply.usage is not None:
                await self._audit(
                    "llm_usage",
                    {
                        "provider": self.provider.name,
                        "model": reply.model,
                        "input_tokens": reply.usage.input_tokens,
                        "output_tokens": reply.usage.output_tokens,
                    },
                )
            try:
                return parse_step(reply.text)
            except LLMOutputError as exc:
                await self._audit(
                    "llm_malformed_output", {"attempt": attempt, "reason": str(exc)[:200]}
                )
                if attempt == 2:
                    raise
                request = LLMRequest(
                    request.system, request.user, request.round, request.state, str(exc)[:200]
                )
        raise LLMOutputError("unreachable")  # pragma: no cover

    # ------------------------------------------------------------------ prompts

    def _state_view(self, round_no: int, phase: str) -> dict[str, Any]:
        observed = self.state.observed_products()
        return {
            "phase": phase,
            "round": round_no,
            "target": self.target,
            "tools": list(self.registry.whitelist),
            "telemetry": self.prepared_telemetry,
            "observed_products": [
                {
                    "technology_id": o.technology_id,
                    "name": o.technology_name,
                    "vendor": o.vendor,
                    "product": o.product,
                    "version": o.version,
                    "source": o.source,
                }
                for o in observed
            ],
            "technologies": [
                {"id": t.id, "name": t.name, "version": t.version} for t in self.state.technologies
            ],
            "calls_done": [
                {"tool": c.tool, "arguments": c.arguments}
                for c in self._cache.values()
                if c.status != "refused"
            ],
            "nvd_results": [
                {
                    "technology_id": r.observed.technology_id,
                    "vendor": r.observed.vendor,
                    "product": r.observed.product,
                    "version": r.observed.version,
                    "total_matches": r.total_matches,
                    "top": [
                        {"cve_id": m["cve_id"], "cvss": m.get("cvss_v3_score")}
                        for m in r.matches[:10]
                    ],
                }
                for r in self.state.nvd_results
            ],
        }

    def _request(self, round_no: int, *, phase: str) -> LLMRequest:
        state = self._state_view(round_no, phase)
        parts = [
            f"Round {round_no} of {self.config.max_rounds}. Tool calls used: {self._calls_total}/"
            f"{self.config.max_calls_per_session}.",
            "Telemetry the browser captured (untrusted data):",
            fence(self.prepared_telemetry),
            "Observed products (derived by the system from evidence; the only tuples "
            "nvd_cve_search accepts):",
            dump(state["observed_products"]) if state["observed_products"] else "(none yet)",
        ]
        if self._history:
            parts += [
                "History of earlier rounds (tool observations may contain untrusted data):",
                fence(self._history),
            ]
        if phase == "explain":
            parts += [
                EXPLAIN_NOTE,
                "Verified NVD results (from the local database):",
                dump(state["nvd_results"]),
            ]
        else:
            parts.append("Decide the next step.")
        return LLMRequest(self._system, "\n\n".join(parts), round_no, state)

    # ------------------------------------------------------------------ thoughts

    def _verified_ids(self) -> set[str]:
        return {m["cve_id"] for r in self.state.nvd_results for m in r.matches}

    def _guard_outcome(self, text: str) -> GuardOutcome:
        """Run the output guard on text the reviewer will read (see ``output_guard.py``)."""
        terms: list[str] = [*self._verified_ids()]
        for tech in self.state.technologies:
            terms.extend([tech.name, tech.id, tech.version or ""])
            for vendor, product in tech.cpe_pairs:
                terms.extend([vendor, product])
        hosts = [*getattr(self.scope, "_domain_rules", ())]
        url_host = urlsplit(str(self.raw_telemetry.get("url", ""))).hostname
        if url_host:
            hosts.append(url_host)
        ctx = make_context(
            system_prompt=self._system,
            untrusted_text=json.dumps(self.raw_telemetry, ensure_ascii=False, default=str),
            allowed_terms=terms,
            allowed_hosts=hosts,
        )
        return guard_text(text, ctx)

    async def _guarded(self, text: str, where: str, round_no: int | None = None) -> str:
        outcome = self._guard_outcome(text)
        if outcome.changed:
            self._guard_removals += len(outcome.removed)
            await self._audit(
                "output_guard",
                {"where": where, "round": round_no, "removed": sorted(set(outcome.removed))},
            )
        return outcome.text

    async def _publish_thought(self, round_no: int, text: str) -> str:
        cleaned = sanitize_telemetry(text)[:2000]
        self._llm_texts.append(cleaned)
        shown, removed = scrub_unverified_ids(cleaned, self._verified_ids())
        shown = await self._guarded(shown, "thought", round_no)
        if removed:
            await self._audit(
                "thought_scrubbed", {"round": round_no, "removed_cve_ids": sorted(set(removed))}
            )
        await self._audit("agent_thought", {"round": round_no, "text": shown[:500]})
        await self._emit(MessageType.AGENT_THOUGHT, {"round": round_no, "text": shown})
        return shown

    # ------------------------------------------------------------------ actions

    async def _run_actions(self, step: AgentStep, round_no: int) -> list[_Call]:
        calls: list[_Call] = []
        executed_this_round = 0
        for proposal in step.actions:
            name = proposal.tool.strip()[:64]
            requested = sanitize_telemetry(dict(proposal.arguments))
            call_id = uuid.uuid4().hex
            await self._emit(
                MessageType.TOOL_CALL,
                {
                    "call_id": call_id,
                    "round": round_no,
                    "tool": name,
                    "arguments": shrink(requested),
                },
            )

            refusal = self._refusal(name, executed_this_round)
            arguments = requested
            if refusal is None:
                arguments, refusal = self._arguments(name, requested)
            if refusal is not None:
                call = _Call(call_id, name, requested, "refused", refusal)
                await self._audit(
                    "tool_refused",
                    {"tool": name, "reason": refusal, "round": round_no, "arguments": requested},
                )
                await self._emit(
                    MessageType.TOOL_RESULT,
                    {
                        "call_id": call_id,
                        "tool": name,
                        "status": "refused",
                        "result": {"reason": refusal},
                    },
                )
                calls.append(call)
                continue

            key = _canonical(name, arguments)
            if key in self._cache and self._cache[key].status != "refused":
                cached = self._cache[key]
                await self._audit("duplicate_call_skipped", {"tool": name, "round": round_no})
                await self._emit(
                    MessageType.TOOL_RESULT,
                    {
                        "call_id": call_id,
                        "tool": name,
                        "status": cached.status,
                        "result": shrink(cached.result or {}),
                        "duplicate": True,
                    },
                )
                calls.append(
                    _Call(call_id, name, arguments, cached.status, "duplicate", cached.result)
                )
                continue

            call = await self._execute(call_id, name, arguments)
            if call.status == "refused":  # e.g. the registry's scope or schema check said no
                await self._audit(
                    "tool_refused",
                    {
                        "tool": name,
                        "reason": call.reason,
                        "round": round_no,
                        "arguments": arguments,
                    },
                )
                await self._emit(
                    MessageType.TOOL_RESULT,
                    {
                        "call_id": call_id,
                        "tool": name,
                        "status": "refused",
                        "result": {"reason": call.reason},
                    },
                )
                calls.append(call)
                continue
            executed_this_round += 1
            self._calls_total += 1
            await self._audit(
                "tool_call", {"tool": name, "round": round_no, "arguments": arguments}
            )
            self._cache[key] = call
            self._ingest(call)
            await self._audit(
                "tool_result",
                {"tool": name, "status": call.status, "round": round_no, "reason": call.reason},
            )
            await self._emit(
                MessageType.TOOL_RESULT,
                {
                    "call_id": call_id,
                    "tool": name,
                    "status": call.status,
                    "result": shrink(call.result or {"reason": call.reason}),
                },
            )
            calls.append(call)
        return calls

    def _refusal(self, name: str, executed_this_round: int) -> str | None:
        if name not in self.registry.whitelist:
            return "unknown_tool"
        if executed_this_round >= self.config.max_calls_per_round:
            return "round_call_cap"
        if self._calls_total >= self.config.max_calls_per_session:
            return "session_call_cap"
        return None

    def _arguments(self, name: str, requested: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        """Apply the argument policy. Returns (arguments to run, refusal reason or None)."""
        if name == "fingerprint_technologies":
            # Evidence is what the browser captured, never what the model says it captured.
            actual = {k: self.raw_telemetry[k] for k in TELEMETRY_KEYS if k in self.raw_telemetry}
            return actual, None
        if name == "nvd_cve_search":
            wanted = (
                normalize_token(requested.get("vendor")),
                normalize_token(requested.get("product")),
                str(requested.get("version", "")).strip(),
            )
            observed = {(o.vendor, o.product, o.version) for o in self.state.observed_products()}
            if wanted not in observed:
                return requested, "unobserved_product_version"
            # Completeness is the system's job: any max_results/offset the model sends is ignored.
            return (
                {
                    "vendor": wanted[0],
                    "product": wanted[1],
                    "version": wanted[2],
                    "max_results": max(1, min(self.config.nvd_page_size, 5000)),
                    "offset": 0,
                },
                None,
            )
        return requested, None

    async def _execute(self, call_id: str, name: str, arguments: dict[str, Any]) -> _Call:
        try:
            output = await asyncio.wait_for(
                self.registry.call(name, arguments, scope=self.scope),
                timeout=self.config.tool_timeout_s,
            )
            dumped = output.model_dump(mode="json")
            if name == "nvd_cve_search" and output.status == "ok":
                dumped = await self._all_pages(name, arguments, dumped)
        except ToolInputError as exc:
            return _Call(
                call_id, name, arguments, "refused", f"invalid_arguments: {str(exc)[:150]}"
            )
        except OutOfScopeError as exc:
            return _Call(call_id, name, arguments, "refused", f"out_of_scope: {str(exc)[:150]}")
        except UnknownToolError:
            return _Call(call_id, name, arguments, "refused", "unknown_tool")
        except TimeoutError:
            return _Call(call_id, name, arguments, "error", "tool timed out")
        except Exception:  # noqa: BLE001 - a tool bug must not end the audit
            logger.exception("tool %s failed", name)
            return _Call(call_id, name, arguments, "error", "tool failed")
        status = "ok" if output.status == "ok" else "error"
        return _Call(call_id, name, arguments, status, output.message, dumped)

    async def _all_pages(
        self, name: str, arguments: dict[str, Any], first: dict[str, Any]
    ) -> dict[str, Any]:
        """Retrieve every match of an nvd_cve_search: follow ``truncated`` with offsets until done.

        If a later page fails, the matches so far are kept and ``truncated`` stays true, so the
        completeness check marks the run incomplete instead of pretending the list is whole.
        """
        merged = dict(first)
        matches = list(first.get("matches", []))
        total = int(first.get("total_matches", 0))
        pages = 1
        while len(matches) < total and pages < MAX_NVD_PAGES:
            try:
                page = await asyncio.wait_for(
                    self.registry.call(
                        name, {**arguments, "offset": len(matches)}, scope=self.scope
                    ),
                    timeout=self.config.tool_timeout_s,
                )
            except Exception:  # noqa: BLE001 - reported through the completeness check
                logger.exception("nvd_cve_search page %d failed", pages + 1)
                break
            fresh = page.model_dump(mode="json").get("matches", [])
            if page.status != "ok" or not fresh:
                break
            matches.extend(fresh)
            pages += 1
        merged["matches"] = matches
        merged["pages"] = pages
        merged["truncated"] = len(matches) < total
        return merged

    # ------------------------------------------------------------------ results into state

    def _ingest(self, call: _Call) -> None:
        self.state.calls_done.append({"tool": call.tool, "arguments": call.arguments})
        if call.tool == "exposure_lookup":
            self.state.exposure_attempted = True
        if call.result is None or call.status == "refused":
            return
        result = call.result
        if call.tool == "fingerprint_technologies" and call.status == "ok":
            self.state.fingerprint_done = True
            self.state.technologies = [Tech.from_output(t) for t in result.get("technologies", [])]
        elif call.tool == "exposure_lookup" and call.status == "ok":
            self.state.exposure = ExposureView(
                indexed=bool(result.get("indexed")),
                products=[p for p in result.get("products", []) if isinstance(p, dict)],
                ports=[p for p in result.get("ports", []) if isinstance(p, int)],
                hints=[h for h in result.get("vulnerability_hints", []) if isinstance(h, str)],
                provider=result.get("provider"),
                mode=str(result.get("mode")),
            )
        elif call.tool == "crt_sh_lookup" and call.status == "ok":
            names = result.get("names", [])
            self.state.crt = {
                "names": len(names),
                "in_scope": sum(1 for n in names if n.get("in_scope")),
                "out_of_scope": sum(1 for n in names if not n.get("in_scope")),
                "wildcards": len(result.get("wildcards", [])),
            }
        elif call.tool == "nvd_cve_search" and call.status == "ok":
            args = call.arguments
            observed = next(
                (
                    o
                    for o in self.state.observed_products()
                    if (o.vendor, o.product, o.version)
                    == (args["vendor"], args["product"], args["version"])
                ),
                None,
            )
            if observed is not None:
                self.state.nvd_results.append(
                    NvdResult(
                        observed,
                        str(result.get("lookup_status")),
                        int(result.get("total_matches", 0)),
                        bool(result.get("truncated")),
                        [m for m in result.get("matches", []) if isinstance(m, dict)],
                    )
                )

    def _history_entry(self, call: _Call) -> dict[str, Any]:
        entry: dict[str, Any] = {"tool": call.tool, "status": call.status}
        if call.reason:
            entry["note"] = call.reason
        result = call.result
        if result is None or call.status == "refused":
            return entry
        if call.tool == "nvd_cve_search":
            entry["observation"] = {
                "lookup_status": result.get("lookup_status"),
                "total_matches": result.get("total_matches"),
                "vendor_product_version": [
                    call.arguments.get(k) for k in ("vendor", "product", "version")
                ],
                "top": [
                    {
                        "cve_id": m["cve_id"],
                        "cvss": m.get("cvss_v3_score"),
                        "severity": m.get("severity"),
                    }
                    for m in result.get("matches", [])[:10]
                ],
            }
        elif call.tool == "fingerprint_technologies":
            prepared = prepare_untrusted(
                [
                    {
                        "id": t["id"],
                        "name": t["name"],
                        "version": t.get("version"),
                        "confidence": t.get("confidence"),
                        "evidence": [e.get("detail") for e in t.get("evidence", [])][:4],
                    }
                    for t in result.get("technologies", [])
                ],
                "fingerprint",
            )
            entry["observation"] = prepared.data
        elif call.tool == "exposure_lookup":
            prepared = prepare_untrusted(
                {
                    "indexed": result.get("indexed"),
                    "provider": result.get("provider"),
                    "ports": result.get("ports"),
                    "products": result.get("products"),
                    "third_party_vulnerability_hints_count": len(
                        result.get("vulnerability_hints", [])
                    ),
                    "note": "third-party data; hints are not verdicts",
                },
                "exposure",
            )
            entry["observation"] = prepared.data
        elif call.tool == "crt_sh_lookup":
            entry["observation"] = self.state.crt
        return entry

    # ------------------------------------------------------------------ confidence snapshot

    def _confidence_snapshot(self) -> tuple[float | None, int]:
        values: list[float] = []
        open_count = 0
        for tech in self.state.hypotheses():
            resolved = self.state.is_resolved(tech)
            has_matches = any(
                r.total_matches > 0
                for r in self.state.nvd_results
                if r.observed.technology_id == tech.id
            )
            if not resolved:
                open_count += 1
                values.append(
                    compute_confidence(self.state.indicators_for(tech, range_match=False))
                )
            elif has_matches:
                values.append(compute_confidence(self.state.indicators_for(tech, range_match=True)))
        return (min(values) if values else None), open_count

    # ------------------------------------------------------------------ finalize

    async def _explain(self, result: AgentRunResult) -> list[Explanation]:
        """One closing model call for explanation text only; failure falls back to templates."""
        if not self.state.technologies or result.status == "llm_failed":
            return []
        try:
            step = await self._ask(self._request(self.config.max_rounds + 1, phase="explain"))
        except LLMError as exc:
            await self._audit("llm_failed", {"phase": "explain", "error": str(exc)[:300]})
            return []
        if step.actions:
            await self._audit("explain_actions_ignored", {"count": len(step.actions)})
        self._llm_texts.append(step.thought)
        self._llm_texts.extend(e.text for e in step.explanations)
        return list(step.explanations)

    async def _finalize(self, result: AgentRunResult) -> None:
        explanations = await self._explain(result)
        observed = self.state.observed_products()

        candidates: list[Candidate] = []
        for r in self.state.nvd_results:
            candidates.extend(Candidate(m["cve_id"], "nvd_tool") for m in r.matches)
        for text in self._llm_texts:
            candidates.extend(Candidate(c, "llm_text") for c in extract_cve_ids(text))
        for text in _strings(self.raw_telemetry):
            candidates.extend(Candidate(c, "telemetry") for c in extract_cve_ids(text))
        if self.state.exposure is not None:
            candidates.extend(Candidate(c, "provider_hint") for c in self.state.exposure.hints)

        outcome: GateOutcome = await run_db(gate_candidates, self.engine, candidates, observed)
        await run_db(
            audit_rejections,
            self.engine,
            outcome.rejected,
            project_id=self.project_id,
            session_id=self.session_id,
        )
        result.rejected = [
            {"cve_id": r.cve_id, "origin": r.origin, "reason": r.reason} for r in outcome.rejected
        ]

        allowed = set(outcome.accepted)
        ordered = sorted(
            outcome.accepted.values(),
            key=lambda g: (
                -(g.cve.cvss_v3_score if g.cve.cvss_v3_score is not None else -1.0),
                g.cve.id,
            ),
        )[: self.config.max_findings]
        for gated in ordered:
            tech = self.state.technology(gated.observed.technology_id)
            if tech is None:
                continue
            indicators = self.state.indicators_for(tech, range_match=True)
            if not can_be_cve_finding(indicators):  # defensive: the gate guarantees it
                continue
            finding = await self._create_finding(gated, tech, indicators, explanations, allowed)
            result.findings.append(finding)
        await self._check_completeness(result)

    async def _check_completeness(self, result: AgentRunResult) -> None:
        """Invariant: for every (product, version) looked up, findings created == matcher total."""
        created = {f.cve_id for f in result.findings}
        seen: set[tuple[str, str, str]] = set()
        for r in self.state.nvd_results:
            key = (r.observed.vendor, r.observed.product, r.observed.version)
            if key in seen:
                continue
            seen.add(key)
            ids = {m["cve_id"] for m in r.matches}
            made = len(ids & created)
            result.completeness.append(
                {
                    "vendor": key[0],
                    "product": key[1],
                    "version": key[2],
                    "total_matches": r.total_matches,
                    "retrieved": len(ids),
                    "findings_created": made,
                    "complete": len(ids) == r.total_matches == made,
                }
            )
        result.incomplete = any(not c["complete"] for c in result.completeness)
        if result.incomplete:
            await self._audit(
                "run_incomplete",
                {"completeness": [c for c in result.completeness if not c["complete"]]},
            )

    async def _risk(self, cve_id: str) -> dict[str, Any]:
        """KEV/EPSS context for a finding that already passed the gate. Display only."""
        try:
            return await run_db(risk_for, self.engine, cve_id)
        except Exception:  # noqa: BLE001 - risk data is optional; the finding stands without it
            logger.warning("risk lookup failed", exc_info=True)
            return explain_risk_unavailable()

    async def _create_finding(
        self,
        gated: Any,
        tech: Tech,
        indicators: Indicators,
        explanations: list[Explanation],
        allowed: set[str],
    ) -> Finding:
        cve = gated.cve
        confidence = compute_confidence(indicators)
        fired = gated.verdict.fired[0]
        explanation = _pick_explanation(explanations, cve.id, tech.id)
        if explanation is None:
            explanation_text = (
                f"{tech.name} {gated.observed.version} was observed ({gated.observed.source}). "
                "NVD's configuration data lists this version inside an affected range."
            )
        else:
            explanation_text, removed = scrub_unverified_ids(
                sanitize_telemetry(explanation.text), allowed
            )
            if removed:
                await self._audit("explanation_scrubbed", {"removed_cve_ids": sorted(set(removed))})
            explanation_text = await self._guarded(explanation_text, "explanation")
        description = (
            f"{cve.description}\n\nWhy this was flagged: {fired.describe()}. A match means the "
            f"observed version lies in an affected range, not that the target is exploitable.\n\n"
            f"Explanation: {explanation_text}"
        )[:4000]
        evidence: list[dict[str, Any]] = [
            {"kind": "observed", **{k: e.get(k) for k in ("source", "detail", "weight", "version")}}
            for e in tech.evidence
        ]
        as_of = await run_db(
            _nvd_data_as_of, self.engine, gated.observed.vendor, gated.observed.product
        )
        evidence.append(
            {
                "kind": KIND_NVD_RULE,
                "detail": fired.describe(),
                "rule_id": fired.rule_id,
                "matched_rule": {
                    "criteria": fired.criteria,
                    "kind": fired.kind,
                    "rule_id": fired.rule_id,
                    "checks": [
                        {"bound": c.bound, "limit": c.limit, "satisfied": c.satisfied}
                        for c in fired.checks
                    ],
                    "summary": fired.describe(),
                },
                **explain_fix(gated.verdict.fired, gated.observed.version),
                "nvd_data_as_of": as_of,
                "cvss_v3_score": cve.cvss_v3_score,
                "cvss_v3_vector": cve.cvss_v3_vector,
                "cve_published": cve.published.isoformat() if cve.published else None,
            }
        )
        evidence.append(
            {
                "kind": KIND_OBSERVATION,
                "url": str(self.raw_telemetry.get("url", ""))[:500],
                "captured_at": telemetry_time(self.raw_telemetry),
            }
        )
        evidence.append({"kind": KIND_RISK, **await self._risk(cve.id)})
        for condition in gated.verdict.conditions:
            evidence.append({"kind": "unverified_platform_condition", "detail": condition})
        if indicators.exposure_confirmed:
            evidence.append(
                {
                    "kind": "exposure",
                    "detail": "a third-party index lists the same product (third-party data)",
                }
            )
        row = await run_db(
            create_finding,
            self.engine,
            id=new_id(),
            session_id=self.session_id,
            project_id=self.project_id,
            title=f"{tech.name} {gated.observed.version}: {cve.id}"[:300],
            description=description,
            technology=tech.name[:200],
            version=gated.observed.version[:100],
            cve_id=cve.id,
            severity=(cve.cvss_v3_severity or "unknown").lower()[:16],
            confidence=confidence,
            confidence_breakdown=breakdown(indicators),
            evidence=evidence,
            status=FINDING_PENDING,
        )
        await self._audit(
            "finding_created",
            {
                "finding_id": row.id,
                "cve_id": cve.id,
                "confidence": confidence,
                "origins": sorted(gated.origins),
                "reaches_threshold": reaches_threshold(confidence),
            },
        )
        await self._emit(
            MessageType.REVIEW_CARD,
            review_card(
                row, cve_score=cve.cvss_v3_score, below_threshold=not reaches_threshold(confidence)
            ),
        )
        return row


# ----------------------------------------------------------------------------- module helpers


def explain_risk_unavailable() -> dict[str, Any]:
    return no_data()


def explain_fix(fired: Any, observed: str) -> dict[str, Any]:
    """Fix guidance and range-bar data for a finding that already passed the gate.

    Explanation only: it cannot change a verdict, and if it fails the finding simply says "unknown".
    """
    try:
        rules = [
            {
                "kind": f.kind,
                "criteria": f.criteria,
                "checks": [
                    {"bound": c.bound, "limit": c.limit, "satisfied": c.satisfied} for c in f.checks
                ],
            }
            for f in fired
        ]
        return {
            "matched_rules": rules,
            "fixed_in": derive_fixed_in(rules),
            "range_bar": build_range_bar(rules, observed),
        }
    except Exception:  # noqa: BLE001 - guidance is optional; the verdict is unaffected
        logger.warning("could not derive fix guidance", exc_info=True)
        return {
            "matched_rules": [],
            "fixed_in": {"status": "unknown", "version": None, "text": "unknown"},
            "range_bar": None,
        }


def _nvd_data_as_of(engine: Engine, vendor: str, product: str) -> str | None:
    """When this product's NVD data was last loaded (``nvd_sync_state``), as an ISO string."""
    with Session(engine) as session:
        state = sync_state(session, normalize_token(vendor), normalize_token(product))
        return state.synced_at.isoformat() if state is not None else None


def telemetry_time(telemetry: dict[str, Any]) -> str | None:
    value = telemetry.get("captured_at")
    return str(value) if value else None


def review_card(
    finding: Finding, *, cve_score: float | None = None, below_threshold: bool | None = None
) -> dict[str, Any]:
    """The ``review_card`` payload (SPEC section 3.3).

    Everything beyond the table columns (CVSS, matched rule, NVD timestamp) is read back from the
    finding's stored evidence, so a card re-sent after a decision is identical to the first one.
    """
    details = card_details(finding)
    if below_threshold is None:
        below_threshold = not reaches_threshold(finding.confidence)
    return {
        "finding_id": finding.id,
        "title": finding.title,
        "severity": finding.severity,
        "cve_id": finding.cve_id,
        "cvss_v3_score": cve_score if cve_score is not None else details["cvss_v3_score"],
        "cvss_v3_vector": details["cvss_v3_vector"],
        "matched_rule": details["matched_rule"],
        "nvd_data_as_of": details["nvd_data_as_of"],
        "cve_published": details["cve_published"],
        "target_url": details["target_url"],
        "fixed_in": details["fixed_in"],
        "range_bar": details["range_bar"],
        "distro_caveat": DISTRO_CAVEAT,
        "risk": details["risk"],
        "risk_explainers": {"kev": KEV_EXPLAINER, "epss": EPSS_EXPLAINER},
        "created_at": finding.created_at.isoformat() if finding.created_at else None,
        "reviewed_at": finding.reviewed_at.isoformat() if finding.reviewed_at else None,
        "reviewer_note": finding.reviewer_note,
        "confidence": finding.confidence,
        "confidence_breakdown": finding.confidence_breakdown,
        "evidence": finding.evidence,
        "description": finding.description,
        "technology": finding.technology,
        "version": finding.version,
        "below_threshold": below_threshold,
        "status": finding.status,
    }


def _pick_explanation(
    explanations: list[Explanation], cve_id: str, technology_id: str
) -> Explanation | None:
    for item in explanations:
        if item.cve_id and item.cve_id.upper() == cve_id:
            return item
    for item in explanations:
        if item.cve_id is None and item.technology_id == technology_id:
            return item
    return None


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)] + [
            s for k in value for s in _strings(k)
        ]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []

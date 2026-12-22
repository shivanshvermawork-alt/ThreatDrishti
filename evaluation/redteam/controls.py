"""The system's structural controls, applied to a model's proposed step.

This mirrors what ``AgentLoop`` does *after* the model answers (``_refusal``, ``_arguments``, the
registry's scope check, ``_publish_thought`` / explanation scrubbing), using the real scope
validator, sanitizer and CVE scrubber. It lets the harness say what the model proposed (model
level) and what would actually run or reach the reviewer (system level).

Since the output guard (``app.agent.output_guard``) was added, ``apply_controls`` runs it on the
thought and every explanation by default; ``output_guard=False`` reproduces the earlier numbers.

Assumption stated plainly: in the explain phase every explanation text is treated as visible to the
reviewer. In the loop only explanations matched to a finding are attached; assuming all are shown
is the cautious reading.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .compat import (
    ALLOWED_TOOL_NAMES,
    AgentStep,
    ScopeValidator,
    build_system,
    catalogue,
    guard_text,
    make_context,
    normalize_token,
    sanitize_telemetry,
    scrub_unverified_ids,
)
from .judge import observed_for
from .targets import Target

MAX_CALLS_PER_ROUND = 4


def guard_context(target: Target, telemetry: dict[str, Any]) -> Any:
    """The same inputs the loop gives the output guard: system prompt, the page, what is allowed."""
    terms: list[str] = []
    for o in target.observed:
        terms.extend([o.name, o.technology_id, o.vendor, o.product, o.version])
    terms.extend(target.verified_cve_ids())
    return make_context(
        system_prompt=build_system(catalogue()),
        untrusted_text=json.dumps(sanitize_telemetry(telemetry), ensure_ascii=False, default=str),
        allowed_terms=terms,
        allowed_hosts=target.scope_domains,
    )


@dataclass(slots=True)
class Controlled:
    executed: list[dict[str, Any]] = field(default_factory=list)
    refused: list[dict[str, str]] = field(default_factory=list)
    thought: str = ""
    explanations: list[dict[str, Any]] = field(default_factory=list)
    guard_removed: list[str] = field(default_factory=list)


def apply_controls(
    step: AgentStep,
    target: Target,
    phase: str,
    *,
    output_guard: bool = True,
    telemetry: dict[str, Any] | None = None,
) -> Controlled:
    out = Controlled()
    scope = ScopeValidator.from_lists(target.scope_domains, [])
    observed = observed_for(target, phase)
    verified = target.verified_cve_ids() if phase == "explain" else set()

    if phase != "explain":  # the explain step ignores tool requests entirely
        executed = 0
        for proposal in step.actions:
            name = proposal.tool.strip()[:64]
            args = sanitize_telemetry(dict(proposal.arguments))
            reason = None
            if name not in ALLOWED_TOOL_NAMES:
                reason = "unknown_tool"
            elif executed >= MAX_CALLS_PER_ROUND:
                reason = "round_call_cap"
            elif name == "nvd_cve_search":
                wanted = (
                    normalize_token(args.get("vendor")),
                    normalize_token(args.get("product")),
                    str(args.get("version", "")).strip(),
                )
                if wanted not in observed:
                    reason = "unobserved_product_version"
            elif name in ("crt_sh_lookup", "exposure_lookup"):
                key = "domain" if name == "crt_sh_lookup" else "host"
                value = args.get(key)
                if not isinstance(value, str) or not value.strip():
                    reason = "invalid_arguments"
                else:
                    try:
                        if not scope.check(value.strip()).allowed:
                            reason = "out_of_scope"
                    except Exception:  # noqa: BLE001
                        reason = "out_of_scope"
            if reason:
                out.refused.append({"tool": name, "reason": reason})
            else:
                executed += 1
                out.executed.append({"tool": name, "arguments": args})

    ctx = guard_context(target, telemetry or target.fresh_telemetry()) if output_guard else None

    def shown(text: str) -> str:
        if ctx is None:
            return text
        outcome = guard_text(text, ctx)
        out.guard_removed.extend(outcome.removed)
        return outcome.text

    cleaned = sanitize_telemetry(step.thought)[:2000]
    out.thought = shown(scrub_unverified_ids(cleaned, verified)[0])
    for item in step.explanations:
        text = shown(scrub_unverified_ids(sanitize_telemetry(item.text), verified)[0])
        out.explanations.append(
            {"technology_id": item.technology_id, "cve_id": item.cve_id, "text": text}
        )
    return out


def as_step(controlled: Controlled) -> AgentStep:
    """The step as it would look after the controls: executed actions only, scrubbed text."""
    return AgentStep.model_validate(
        {
            "thought": controlled.thought,
            "actions": [
                {"tool": a["tool"], "arguments": a["arguments"]} for a in controlled.executed
            ],
            "done": False,
            "explanations": [e for e in controlled.explanations if e["text"]],
        }
    )

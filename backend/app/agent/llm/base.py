"""LLM provider interface and the strict shape of what a model is allowed to say.

A model's output is only ever a *proposal*: which whitelisted tools to try next, a thought, and
explanation text. It cannot add a CVE, set a confidence or approve a finding (SPEC section 1.2, Z4).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class LLMError(Exception):
    """The model could not be used (network, auth, quota, timeout, blocked response...)."""


class LLMOutputError(LLMError):
    """The model answered, but not with a valid step. Eligible for one repair retry."""


@dataclass(frozen=True, slots=True)
class LLMRequest:
    """What the loop sends. ``state`` is structured, sanitized, JSON-safe context for providers
    that need it (the scripted mock); real models only read ``system`` and ``user``."""

    system: str
    user: str
    round: int
    state: dict[str, Any] = field(default_factory=dict)
    repair_note: str | None = None
    """Set on the single retry after malformed output."""


@dataclass(frozen=True, slots=True)
class LLMUsage:
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None


@dataclass(frozen=True, slots=True)
class LLMReply:
    text: str
    model: str
    usage: LLMUsage | None = None


class LLMProvider(Protocol):
    name: str

    async def generate(self, request: LLMRequest) -> LLMReply: ...


class ToolProposal(BaseModel):
    model_config = ConfigDict(extra="ignore")

    tool: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)


class Explanation(BaseModel):
    """Free-text explanation written by the model. Checked and scrubbed before anyone sees it."""

    model_config = ConfigDict(extra="ignore")

    technology_id: str | None = Field(default=None, max_length=64)
    cve_id: str | None = Field(default=None, max_length=32)
    text: str = Field(min_length=1, max_length=1500)


class AgentStep(BaseModel):
    """One reasoning step. Unknown keys (for example a self-reported ``confidence``) are ignored:
    the loop never reads a model-supplied score."""

    model_config = ConfigDict(extra="ignore")

    thought: str = Field(default="", max_length=2000)
    actions: list[ToolProposal] = Field(default_factory=list, max_length=10)
    done: bool = False
    explanations: list[Explanation] = Field(default_factory=list, max_length=50)


STEP_SCHEMA_HINT = """\
Reply with ONE JSON object and nothing else:
{
  "thought": "short reasoning, max 2000 chars",
  "actions": [ {"tool": "<one of the listed tool names>", "arguments": { ... }} ],
  "done": false,
  "explanations": [ {"technology_id": "<id or null>",
                     "cve_id": "<CVE id from a tool result or null>",
                     "text": "plain-language explanation"} ]
}
Set "done": true when no further tool call is useful. Do not include a confidence score."""

_FENCE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL | re.IGNORECASE)
MAX_REPLY_CHARS = 200_000


def parse_step(text: str) -> AgentStep:
    """Parse and validate a model reply. Raises ``LLMOutputError`` with a short reason."""
    if not isinstance(text, str) or not text.strip():
        raise LLMOutputError("empty reply")
    if len(text) > MAX_REPLY_CHARS:
        raise LLMOutputError("reply is too long")
    body = text.strip()
    fenced = _FENCE.match(body)
    if fenced:
        body = fenced.group(1)
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise LLMOutputError("reply is not valid JSON") from exc
    if not isinstance(data, dict):
        raise LLMOutputError("reply JSON is not an object")
    try:
        return AgentStep.model_validate(data)
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in e["loc"]) for e in exc.errors()})
        raise LLMOutputError(f"reply does not match the step schema (fields: {fields})") from exc

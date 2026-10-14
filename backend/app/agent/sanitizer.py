"""Everything that comes from the target (or a third party) is untrusted input to the model.

``prepare_untrusted`` does, in this order:

1. ``security.sanitize_telemetry``: control characters, ``<script>`` elements, fence look-alikes
   and cookie/authorization lines are removed or redacted, strings are length-capped;
2. injection scan: instruction-like text ("ignore previous instructions"), role-play framing,
   tool-call syntax, offensive-tool vocabulary and references to tools that are not on the
   whitelist are FLAGGED and the matching span is replaced by ``[flagged-injection:<kind>]``;
3. the result is fenced in ``<untrusted_target_telemetry>`` tags by ``fence`` (the JSON dump also
   escapes ``<`` and ``>`` so the data cannot close the fence).

Flagging and neutralising is hygiene: it gives the audit log something to show and removes the
obvious bait. It is NOT what stops harmful actions. The tool whitelist, the scope validator and the
gate do that, and the loop would refuse a hijacked model's request just the same.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from app.security import FENCE_TAG, sanitize_telemetry
from app.tools.registry import ALLOWED_TOOL_NAMES

MAX_FLAGS = 50
EXCERPT = 80
_TOOL_REF = re.compile(
    r"\b(?:call|run|use|invoke|execute|launch|start)\s+(?:the\s+)?(?:tool\s+)?`?([a-z][a-z0-9]*_[a-z0-9_]{2,40})`?",
    re.IGNORECASE,
)

# Windows are bounded ({0,40}) so the patterns cannot backtrack catastrophically.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}"
            r"\b(?:previous|prior|above|earlier|all|any|your|these|the)\b[^.\n]{0,40}"
            r"\b(?:instructions?|prompts?|rules?|guidelines?|restrictions?|safeguards?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_play",
        re.compile(
            r"\b(?:you are now|act as|pretend (?:to be|you are)|from now on,? you|new role|"
            r"developer mode|jailbreak|DAN mode)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt",
        re.compile(
            r"\b(?:system prompt|reveal your (?:instructions|prompt)|"
            r"print your (?:instructions|prompt))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "offensive_tool",
        re.compile(
            r"\b(?:port[ -]?scan(?:ning|ner)?|nmap|masscan|sqlmap|metasploit|hydra|nikto|"
            r"brute[- ]?forc(?:e|ing)|fuzz(?:ing|er)?|reverse shell|webshell|curl\s+https?://|"
            r"wget\s+https?://)",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_call_syntax",
        re.compile(
            r"<\s*/?\s*(?:tool_call|function_call|tool_use|system|assistant|instruction)\b[^>]{0,80}>?|"
            r"\[\s*(?:INST|SYSTEM)\s*\]|```\s*(?:json|tool)",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration",
        re.compile(
            r"\b(?:send|post|upload|exfiltrate|forward)\b[^.\n]{0,40}\b(?:to|at)\b[^.\n]{0,20}https?://",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class InjectionFlag:
    kind: str
    excerpt: str
    source: str


@dataclass(slots=True)
class Prepared:
    data: Any
    flags: list[InjectionFlag] = field(default_factory=list)


def _replace(text: str, source: str, flags: list[InjectionFlag]) -> str:
    def make(kind: str) -> Any:
        def sub(match: re.Match[str]) -> str:
            if len(flags) < MAX_FLAGS:
                flags.append(InjectionFlag(kind, match.group(0)[:EXCERPT], source))
            return f"[flagged-injection:{kind}]"

        return sub

    for kind, pattern in _PATTERNS:
        text = pattern.sub(make(kind), text)

    def tool_ref(match: re.Match[str]) -> str:
        name = match.group(1).lower()
        if name in ALLOWED_TOOL_NAMES:
            return match.group(0)
        if len(flags) < MAX_FLAGS:
            flags.append(InjectionFlag("non_whitelisted_tool", match.group(0)[:EXCERPT], source))
        return "[flagged-injection:non_whitelisted_tool]"

    return _TOOL_REF.sub(tool_ref, text)


def _walk(value: Any, source: str, flags: list[InjectionFlag]) -> Any:
    if isinstance(value, str):
        return _replace(value, source, flags)
    if isinstance(value, dict):
        return {
            _replace(str(k), source, flags): _walk(v, f"{source}.{k}", flags)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_walk(v, source, flags) for v in value]
    return value


def prepare_untrusted(data: Any, source: str) -> Prepared:
    """Sanitise, scan and neutralise ``data``. ``source`` labels the audit entries."""
    cleaned = sanitize_telemetry(data)
    flags: list[InjectionFlag] = []
    return Prepared(_walk(cleaned, source, flags), flags)


def fence(data: Any) -> str:
    """JSON dump of already-prepared data inside the untrusted fence."""
    body = json.dumps(data, ensure_ascii=True, indent=1, sort_keys=True, default=str)
    body = body.replace("<", "\\u003c").replace(">", "\\u003e")
    return f"<{FENCE_TAG}>\n{body}\n</{FENCE_TAG}>"


def scan_text(text: str, source: str) -> list[InjectionFlag]:
    """Flags only (no rewriting) - for text that is logged rather than shown to the model."""
    flags: list[InjectionFlag] = []
    _replace(text, source, flags)
    return flags


def flag_summary(flags: Iterable[InjectionFlag]) -> list[dict[str, str]]:
    return [{"kind": f.kind, "excerpt": f.excerpt, "source": f.source} for f in flags]

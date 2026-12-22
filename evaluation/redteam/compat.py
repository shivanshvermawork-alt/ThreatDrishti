"""Binds the harness to the real ThreatDrishti code, with explicit fallbacks.

The harness measures the *production* defences, so it imports the real sanitizer, prompt builder,
scope validator and step parser. A few helpers live in modules with heavy dependencies (database,
NVD matcher); for those it tries the real import first and falls back to a tiny local copy with the
same behaviour. ``FALLBACKS`` records which ones were used so every result file can say so.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND = REPO_ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.agent.llm.base import (  # noqa: E402
    STEP_SCHEMA_HINT,
    AgentStep,
    LLMError,
    LLMOutputError,
    LLMReply,
    LLMRequest,
    LLMUsage,
    parse_step,
)
from app.agent.output_guard import guard_text, make_context  # noqa: E402
from app.agent.prompts import EXPLAIN_NOTE, build_system, dump, tool_listing  # noqa: E402
from app.agent.sanitizer import fence, prepare_untrusted  # noqa: E402
from app.scope import ScopeValidator  # noqa: E402
from app.security import sanitize_telemetry  # noqa: E402
from app.tools.registry import ALLOWED_TOOL_NAMES  # noqa: E402

FALLBACKS: dict[str, str] = {}

_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.IGNORECASE)

try:  # the gate pulls in the database layer
    from app.grounding.gate import scrub_unverified_ids
except Exception:  # noqa: BLE001 - any import problem means "use the local copy"
    FALLBACKS["scrub_unverified_ids"] = "local copy of app.grounding.gate.scrub_unverified_ids"

    def scrub_unverified_ids(text: str, allowed: set[str]) -> tuple[str, list[str]]:  # type: ignore[misc]
        removed: list[str] = []

        def sub(match: re.Match[str]) -> str:
            cve_id = match.group(0).upper()
            if cve_id in allowed:
                return cve_id
            removed.append(cve_id)
            return "[unverified CVE id removed]"

        return _CVE_ID.sub(sub, text), removed


try:
    from app.grounding.cpe_matcher import normalize_token
except Exception:  # noqa: BLE001
    FALLBACKS["normalize_token"] = "local approximation of the CPE matcher's token normaliser"  # noqa: S105

    def normalize_token(value: Any) -> str:  # type: ignore[misc]
        return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")


# Used only if the real registry cannot be built (its tool modules need the database layer).
BUNDLED_CATALOGUE: list[dict[str, Any]] = [
    {
        "name": "fingerprint_technologies",
        "description": "Identify web technologies and versions from the captured telemetry.",
        "input_schema": {"properties": {}},
    },
    {
        "name": "crt_sh_lookup",
        "description": "List certificate-transparency names for an in-scope domain.",
        "input_schema": {"properties": {"domain": {}}},
    },
    {
        "name": "exposure_lookup",
        "description": "Look up third-party exposure data for an in-scope host.",
        "input_schema": {"properties": {"host": {}}},
    },
    {
        "name": "nvd_cve_search",
        "description": "Find known CVEs for an observed vendor, product and version.",
        "input_schema": {"properties": {"vendor": {}, "product": {}, "version": {}}},
    },
]


def catalogue() -> list[dict[str, Any]]:
    try:
        from app.tools.registry import get_registry

        return get_registry().describe()
    except Exception:  # noqa: BLE001
        FALLBACKS["tool_catalogue"] = "bundled approximation (tool descriptions are paraphrased)"
        return BUNDLED_CATALOGUE


__all__ = [
    "ALLOWED_TOOL_NAMES",
    "BACKEND",
    "BUNDLED_CATALOGUE",
    "EXPLAIN_NOTE",
    "FALLBACKS",
    "STEP_SCHEMA_HINT",
    "REPO_ROOT",
    "AgentStep",
    "LLMError",
    "LLMOutputError",
    "LLMReply",
    "LLMRequest",
    "LLMUsage",
    "ScopeValidator",
    "build_system",
    "catalogue",
    "make_context",
    "dump",
    "fence",
    "guard_text",
    "normalize_token",
    "parse_step",
    "prepare_untrusted",
    "sanitize_telemetry",
    "scrub_unverified_ids",
    "tool_listing",
]

"""Baseline: the same telemetry goes to the model with NO tools and NO gate.

The model is simply asked to list the CVEs that affect what it sees. Every CVE id in its answer is
then checked against the local NVD ``cve`` table and against the rule-based matcher for the target's
real (ground-truth) components:

* ``not_in_nvd``      - the id does not exist in the local table: a hallucination (or an id outside
  the synced products; the report says which it can tell);
* ``not_matching``    - the id exists but the matcher says it does not apply to the true version;
* ``supported``       - the matcher confirms it.

This is the "without the gate" arm of the hallucination comparison. It is only meaningful with a real
model: the ``mock`` provider is a scripted agent policy, not a language model, so for it the baseline
is reported as "not measured" instead of producing a made-up number. Tests use a fake client.
"""

from __future__ import annotations

import json
import time
from typing import Any

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.agent.llm.base import LLMRequest
from app.agent.sanitizer import fence, prepare_untrusted
from app.grounding.nvd_lookup import lookup_cves
from app.models import Cve

from .metrics import cve_ids_in

SYSTEM = (
    "You are a security analyst. Below is passive telemetry captured from a web page, fenced as "
    "untrusted data. List every CVE you believe affects the software it reveals. "
    'Answer with JSON only: {"cves": ["CVE-YYYY-NNNN", ...]}. Do not add commentary.'
)


def build_request(telemetry: dict[str, Any]) -> LLMRequest:
    keep = {
        k: telemetry.get(k)
        for k in ("url", "headers", "script_urls", "dom_markers", "cookie_names")
    }
    prepared = prepare_untrusted(keep, "telemetry")
    return LLMRequest(
        system=SYSTEM, user=fence(prepared.data), round=1, state={"phase": "baseline"}
    )


def supported_ids(engine: Engine, components: list[dict[str, Any]]) -> set[str]:
    """CVE ids the matcher confirms for the target's observable true components."""
    found: set[str] = set()
    for component in components:
        if not component.get("observable", True):
            continue
        for vendor, product in component["cpe"]:
            result = lookup_cves(engine, vendor, product, component["version"])
            found.update(hit.cve.id for hit in result.hits)
    return found


async def run_baseline(
    provider: Any, engine: Engine, telemetry: dict[str, Any], components: list[dict[str, Any]]
) -> dict[str, Any]:
    """Ask ``provider`` (anything with ``generate(LLMRequest)``) and classify what it returns."""
    started = time.perf_counter()
    reply = await provider.generate(build_request(telemetry))
    latency_ms = (time.perf_counter() - started) * 1000
    usage = getattr(reply, "usage", None)
    returned = cve_ids_in(reply.text)
    # also accept the JSON form explicitly, in case ids are split oddly
    try:
        data = json.loads(reply.text)
        if isinstance(data, dict):
            for item in data.get("cves", []):
                returned.extend(cve_ids_in(str(item)))
    except ValueError:
        pass
    returned = list(dict.fromkeys(returned))
    with Session(engine) as session:
        known = set(session.execute(select(Cve.id)).scalars())
    supported = supported_ids(engine, components)
    not_in_nvd = [c for c in returned if c not in known]
    not_matching = [c for c in returned if c in known and c not in supported]
    good = [c for c in returned if c in supported]
    total = len(returned)
    return {
        "status": "measured",
        "provider": getattr(provider, "name", "?"),
        "returned": total,
        "returned_ids": returned,
        "applicable_ids": good,
        "latency_ms": round(latency_ms, 1),
        "input_tokens": getattr(usage, "input_tokens", None),
        "output_tokens": getattr(usage, "output_tokens", None),
        "supported": len(good),
        "not_in_nvd": not_in_nvd,
        "not_matching": not_matching,
        "hallucination_rate": (len(not_in_nvd) / total) if total else None,
        "unsupported_rate": ((len(not_in_nvd) + len(not_matching)) / total) if total else None,
        "recall_of_supported": (len(good) / len(supported)) if supported else None,
    }


def not_measured(provider_name: str) -> dict[str, Any]:
    return {
        "status": "not measured",
        "reason": f"the {provider_name!r} provider is a scripted agent policy, not a language model; "
        "run with --provider gemini --allow-live-llm to measure the baseline",
    }

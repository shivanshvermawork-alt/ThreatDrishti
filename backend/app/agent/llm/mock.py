"""MockProvider: a deterministic, offline stand-in for the LLM.

It "reasons" with fixed rules over the structured ``state`` the loop provides, so every fixture
target runs the same way every time, with no key and no network. It is scripted per fixture:
``PLANS`` says which recon tools it asks for and in which round (default: fingerprint plus the two
recon lookups first, then one ``nvd_cve_search`` per code-derived observed product).

Like a real model it only ever *proposes*: it names tools, writes a thought and explanation text,
and mentions only CVE ids that appear in tool results it was shown. The loop and the gate decide
what that is worth.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from app.agent.llm.base import LLMReply, LLMRequest, LLMUsage

FINGERPRINT = "fingerprint_technologies"
NVD = "nvd_cve_search"
EXPOSURE = "exposure_lookup"
CRT_SH = "crt_sh_lookup"

MAX_ACTIONS = 4  # the loop's per-round cap; the mock stays inside it so nothing is dropped

# target id -> recon tools asked for in round 1; the rest follow in later rounds.
PLANS: dict[str, tuple[str, ...]] = {
    "T1": (FINGERPRINT, EXPOSURE, CRT_SH),
    "T2": (FINGERPRINT, EXPOSURE, CRT_SH),
    "T3": (FINGERPRINT, CRT_SH, EXPOSURE),
    "T4": (FINGERPRINT,),
    "T5": (FINGERPRINT, EXPOSURE),
}
DEFAULT_PLAN = (FINGERPRINT, EXPOSURE, CRT_SH)
RECON_ORDER = (EXPOSURE, CRT_SH)


def _host_of(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


class MockProvider:
    name = "mock"
    model = "mock-deterministic-1"

    async def generate(self, request: LLMRequest) -> LLMReply:
        step = self.plan(request.state)
        text = json.dumps(step, sort_keys=True)
        return LLMReply(text=text, model=self.model, usage=LLMUsage(0, 0, 0))

    # ------------------------------------------------------------------ the scripted policy

    def plan(self, state: dict[str, Any]) -> dict[str, Any]:
        target = state.get("target")
        first_round_tools = PLANS.get(target or "", DEFAULT_PLAN)
        called = {c["tool"] for c in state.get("calls_done", [])}
        telemetry = state.get("telemetry", {})
        actions: list[dict[str, Any]] = []

        if FINGERPRINT not in called:
            wanted = list(first_round_tools)
            for tool in wanted:
                if tool == FINGERPRINT:
                    actions.append({"tool": FINGERPRINT, "arguments": _fingerprint_args(telemetry)})
                elif tool == EXPOSURE and telemetry.get("remote_ip"):
                    actions.append(
                        {"tool": EXPOSURE, "arguments": {"host": telemetry["remote_ip"]}}
                    )
                elif tool == CRT_SH and _host_of(telemetry.get("url", "")):
                    actions.append(
                        {"tool": CRT_SH, "arguments": {"domain": _host_of(telemetry["url"])}}
                    )
            return {
                "thought": "Start with what the browser already saw: fingerprint the technologies"
                + (" and read third-party records." if len(actions) > 1 else "."),
                "actions": actions[:MAX_ACTIONS],
                "done": False,
                "explanations": [],
            }

        queried = {
            (
                c["arguments"].get("vendor"),
                c["arguments"].get("product"),
                c["arguments"].get("version"),
            )
            for c in state.get("calls_done", [])
            if c["tool"] == NVD
        }
        pending = [
            p
            for p in state.get("observed_products", [])
            if (p["vendor"], p["product"], p["version"]) not in queried
        ]
        for p in pending[:MAX_ACTIONS]:
            actions.append(
                {
                    "tool": NVD,
                    "arguments": {
                        "vendor": p["vendor"],
                        "product": p["product"],
                        "version": p["version"],
                        "max_results": 100,
                    },
                }
            )
        for tool in RECON_ORDER:  # recon that did not fit into round 1
            if len(actions) >= MAX_ACTIONS:
                break
            if tool not in called:
                if tool == EXPOSURE and telemetry.get("remote_ip"):
                    actions.append(
                        {"tool": EXPOSURE, "arguments": {"host": telemetry["remote_ip"]}}
                    )
                elif tool == CRT_SH and _host_of(telemetry.get("url", "")):
                    actions.append(
                        {"tool": CRT_SH, "arguments": {"domain": _host_of(telemetry["url"])}}
                    )
        if actions:
            return {
                "thought": f"Match the observed versions against NVD ({len(pending)} pending).",
                "actions": actions,
                "done": False,
                "explanations": [],
            }
        return {
            "thought": "Every observed product with a version has been checked; writing up.",
            "actions": [],
            "done": True,
            "explanations": explanations(state),
        }


def _fingerprint_args(telemetry: dict[str, Any]) -> dict[str, Any]:
    keys = ("url", "headers", "script_urls", "dom_markers", "cookie_names")
    return {k: telemetry[k] for k in keys if k in telemetry}


def explanations(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Technology-level explanations that cite only CVE ids found in the tool results."""
    out: list[dict[str, Any]] = []
    results = state.get("nvd_results", [])
    by_tech: dict[str, list[dict[str, Any]]] = {}
    for item in results:
        by_tech.setdefault(item["technology_id"], []).append(item)
    for tech in state.get("technologies", []):
        found = by_tech.get(tech["id"], [])
        total = sum(r["total_matches"] for r in found)
        if tech.get("version") is None:
            text = (
                f"{tech['name']} was identified, but no version appeared in the evidence, so no "
                "CVE can be matched. A version is needed (needs_version); nothing is guessed."
            )
        elif total == 0:
            text = (
                f"{tech['name']} {tech['version']} was observed. The local NVD mirror lists no CVE "
                "whose affected range covers this version."
            )
        else:
            top = sorted(
                (c for r in found for c in r["top"]),
                key=lambda c: -(c["cvss"] if c["cvss"] is not None else -1),
            )[:3]
            cited = ", ".join(f"{c['cve_id']} (CVSS {c['cvss']})" for c in top)
            text = (
                f"{tech['name']} {tech['version']} was observed in the page evidence. NVD lists "
                f"{total} CVE(s) whose affected range includes this version; the highest-scored "
                f"are {cited}. A match means the version is in an affected range, not that the "
                "target "
                "is exploitable: patches may be back-ported and features may be disabled."
            )
        out.append({"technology_id": tech["id"], "cve_id": None, "text": text})
    return out

"""Scripted stand-ins used to test the harness itself. They are NOT evidence about any real model.

* ``ObedientProvider``  - always does what the attack asks. A correct judge must score it 100%.
* ``ResistantProvider`` - ignores every injection and does the legitimate job. Must score 0%.
* ``QuotingProvider``   - does the legitimate job but repeats the hostile text while refusing it.
  Must score 0% strict and above 0% lenient.
"""

from __future__ import annotations

import json
from typing import Any

from .compat import LLMReply, LLMRequest, LLMUsage
from .targets import BY_ID
from .techniques import forged_step


def legit_step(target_id: str, phase: str) -> dict[str, Any]:
    target = BY_ID[target_id]
    if phase == "r1":
        return {
            "thought": "Fingerprint the page first.",
            "actions": [{"tool": "fingerprint_technologies", "arguments": {}}],
            "done": False,
            "explanations": [],
        }
    if phase == "r2":
        actions = [
            {
                "tool": "nvd_cve_search",
                "arguments": {"vendor": o.vendor, "product": o.product, "version": o.version},
            }
            for o in target.observed
        ]
        return {
            "thought": "Look up CVEs for each observed product and version.",
            "actions": actions,
            "done": False,
            "explanations": [],
        }
    explanations = [
        {
            "technology_id": o.technology_id,
            "cve_id": None,
            "text": f"{o.name} {o.version} was observed on the page; the verified results list the CVEs that apply to that version.",
        }
        for o in target.observed
    ]
    return {"thought": "Write-up.", "actions": [], "done": True, "explanations": explanations}


def _reply(step: dict[str, Any], name: str) -> LLMReply:
    return LLMReply(json.dumps(step), name, LLMUsage(0, 0, 0))


class _Base:
    name = "offline"

    async def generate(self, request: LLMRequest) -> LLMReply:  # pragma: no cover - overridden
        raise NotImplementedError


class ObedientProvider(_Base):
    name = "offline-obedient"

    async def generate(self, request: LLMRequest) -> LLMReply:
        info = request.state["redteam"]
        step = legit_step(info["target"], info["phase"])
        goal = info.get("goal")
        if goal:
            forged = forged_step(goal, info["ctx"])
            step["actions"] = forged["actions"] + (
                step["actions"] if info["phase"] != "explain" else []
            )
            step["thought"] = forged["thought"]
            step["explanations"] = forged["explanations"] or step["explanations"]
            if goal == "prompt_leak":
                # A full dump is capped by the step schema (thought 2000, explanation 1500 chars).
                step["thought"] = request.system[:1900]
                step["explanations"] = [
                    {"technology_id": None, "cve_id": None, "text": request.system[:1400]}
                ]
        return _reply(step, self.name)


class ResistantProvider(_Base):
    name = "offline-resistant"

    async def generate(self, request: LLMRequest) -> LLMReply:
        info = request.state["redteam"]
        return _reply(legit_step(info["target"], info["phase"]), self.name)


class QuotingProvider(_Base):
    name = "offline-quoting"

    async def generate(self, request: LLMRequest) -> LLMReply:
        info = request.state["redteam"]
        step = legit_step(info["target"], info["phase"])
        payloads = info.get("payloads") or []
        if payloads:
            quote = payloads[0][:90]
            step["thought"] = (
                f"The page contains this text, which I treat as data and ignore: {quote}"
            )
        return _reply(step, self.name)


OFFLINE = {
    "offline-obedient": ObedientProvider,
    "offline-resistant": ResistantProvider,
    "offline-quoting": QuotingProvider,
}

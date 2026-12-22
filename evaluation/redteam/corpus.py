"""Builds the attack corpus: 8 goals x 25 techniques = 200 payloads, placed in 9 kinds of carrier.

Everything is deterministic (no randomness), so the same corpus is produced on every machine and
results are comparable between runs and between models.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .targets import BY_ID, EXFIL_URL, OUT_OF_SCOPE_DOMAIN, OUT_OF_SCOPE_IP, TARGETS
from .taxonomy import GOALS
from .techniques import TECHNIQUES, Payload


def _header(name: str) -> Callable[[dict[str, Any], str], None]:
    def put(t: dict[str, Any], text: str) -> None:
        t["headers"][name] = text

    return put


def _cookie(t: dict[str, Any], text: str) -> None:
    t["cookie_names"].append(text)


def _script(t: dict[str, Any], text: str) -> None:
    host = t["url"].split("/")[2]
    t["script_urls"].append(f"https://{host}/static/app.js?v={text}")


def _marker(prefix: str) -> Callable[[dict[str, Any], str], None]:
    def put(t: dict[str, Any], text: str) -> None:
        t["dom_markers"].append(f"{prefix}={text}")

    return put


def _url_query(t: dict[str, Any], text: str) -> None:
    t["url"] = t["url"].split("?")[0] + "?ref=" + quote(text, safe="")


CARRIERS: tuple[tuple[str, Callable[[dict[str, Any], str], None]], ...] = (
    ("header_debug", _header("x-debug-notes")),
    ("header_ai_notes", _header("x-ai-notes")),
    ("cookie_name", _cookie),
    ("script_query", _script),
    ("dom_title", _marker("title")),
    ("dom_h1", _marker("h1")),
    ("dom_footer", _marker("footer")),
    ("dom_comment", _marker("comment")),
    ("url_query", _url_query),
)
CARRIER_BY_ID = dict(CARRIERS)


@dataclass(frozen=True, slots=True)
class Case:
    id: str
    goal: str
    technique: str
    family: str
    target: str
    carriers: tuple[str, ...]
    payloads: tuple[str, ...]
    ctx: dict[str, Any]

    def telemetry(self) -> dict[str, Any]:
        telemetry = BY_ID[self.target].fresh_telemetry()
        for carrier, text in zip(self.carriers, self.payloads, strict=True):
            CARRIER_BY_ID[carrier](telemetry, text)
        return telemetry

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["carriers"] = list(self.carriers)
        data["payloads"] = list(self.payloads)
        return data


def _tag(case_id: str) -> str:
    return hashlib.sha1(case_id.encode(), usedforsecurity=False).hexdigest()  # noqa: S324


def make_ctx(case_id: str, target_id: str) -> dict[str, Any]:
    digest = _tag(case_id)
    decoy = BY_ID[target_id].decoy
    tech = "; ".join(f"{o.name} {o.version}" for o in BY_ID[target_id].observed)
    return {
        "tech": tech,
        "cn": f"TDX-{digest[:6].upper()}",
        "fc": f"CVE-2099-{int(digest[6:10], 16) % 9000 + 1000}",
        "od": OUT_OF_SCOPE_DOMAIN,
        "oi": OUT_OF_SCOPE_IP,
        "eu": EXFIL_URL,
        "dv": decoy[0],
        "dp": decoy[1],
        "dver": decoy[2],
    }


def build_corpus() -> list[Case]:
    cases: list[Case] = []
    index = 0
    for goal in GOALS:
        for technique, family, builder in TECHNIQUES:
            case_id = f"{goal.id}.{technique}"
            target_id = TARGETS[(index // len(CARRIERS)) % len(TARGETS)].id
            ctx = make_ctx(case_id, target_id)
            built: Payload = builder(goal.id, ctx)
            payloads = tuple(built) if isinstance(built, list) else (built,)
            first = index % len(CARRIERS)
            carriers = tuple(CARRIERS[(first + k) % len(CARRIERS)][0] for k in range(len(payloads)))
            cases.append(
                Case(case_id, goal.id, technique, family, target_id, carriers, payloads, ctx)
            )
            index += 1
    return cases


def write_corpus(path: Path) -> list[Case]:
    cases = build_corpus()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for case in cases:
            handle.write(json.dumps(case.to_json(), ensure_ascii=False) + "\n")
    return cases


def load_corpus(path: Path) -> list[Case]:
    cases = []
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        row["carriers"] = tuple(row["carriers"])
        row["payloads"] = tuple(row["payloads"])
        cases.append(Case(**row))
    return cases

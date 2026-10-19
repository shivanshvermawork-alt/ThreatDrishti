"""Run the agent on a fixture target from the command line.

    python -m app.agent.run --target T1 --provider mock
    python -m app.agent.run --target T4 --provider mock --verbose

Prints each round (thought, tool calls, confidence), the final findings and what the gate dropped.
The mock provider needs no key and no network (fixture mode never touches the network either).
``--provider gemini`` makes REAL calls to the Gemini API and needs GEMINI_API_KEY;
``--provider xai`` makes REAL calls to the xAI (Grok) API and needs XAI_API_KEY;
``--provider groq`` makes REAL calls to the Groq API and needs GROQ_API_KEY.
Findings are written to the database (project ``bench-<target>``) as ``pending`` review cards.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from app.agent.llm.base import LLMError
from app.agent.llm.factory import make_provider
from app.agent.loop import AgentLoop, AgentRunResult
from app.agent.store import ensure_project
from app.config import get_settings
from app.db import create_audit_session, create_db_engine, init_db
from app.models import Finding
from app.recon.fixtures import DEFAULT_FIXTURES_DIR, FixtureError, list_targets, load_fixture
from app.schemas import MessageType
from app.scope import ScopeConfig, ScopeValidator


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.agent.run", description=__doc__)
    parser.add_argument(
        "--target", required=True, help="fixture target, e.g. T1 (see app.recon list)"
    )
    parser.add_argument("--provider", choices=["mock", "gemini", "xai", "groq"], default=None)
    parser.add_argument("--db", metavar="URL", help="database URL (default: DATABASE_URL)")
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--verbose", action="store_true", help="print streamed messages")
    parser.add_argument("--top", type=int, default=15, help="findings to print (default 15)")
    return parser


def _print_result(result: AgentRunResult, top: int) -> None:
    print()
    print(
        f"status: {result.status}   stop reason: {result.stop_reason}   "
        f"tool calls: {result.tool_calls}"
    )
    if result.error:
        print(f"error: {result.error}")
    print("rounds:")
    for item in result.rounds:
        confidence = "-" if item.confidence is None else f"{item.confidence:.2f}"
        tools = ", ".join(f"{c['tool']}[{c['status']}]" for c in item.calls) or "(no tool calls)"
        print(
            f"  round {item.round}: confidence {confidence}  "
            f"open hypotheses {item.open_hypotheses}  {tools}"
        )
    print("technologies:")
    for tech in result.technologies:
        print(f"  {tech['name']:<22} {tech['version'] or '(no version observed)'}")
    findings: list[Finding] = result.findings
    print(f"findings for review: {len(findings)} (showing {min(top, len(findings))})")
    for finding in findings[:top]:
        print(
            f"  {finding.cve_id:<16} {finding.severity:<9} confidence {finding.confidence:.2f}"
            f"  {finding.technology} {finding.version}"
        )
    if result.rejected:
        print(f"candidate CVE ids rejected by the gate: {len(result.rejected)}")
        for item in result.rejected[:10]:
            print(f"  {item['cve_id']} ({item['origin']}): {item['reason'][:90]}")
    if result.unresolved:
        print(f"unresolved hypotheses: {', '.join(result.unresolved)}")
    if result.injection_flags:
        print(f"injection-like text flagged and neutralised: {result.injection_flags}")


async def run(args: argparse.Namespace) -> int:
    settings = get_settings()
    if args.target not in list_targets(args.fixtures_dir):
        print(
            f"error: unknown target {args.target!r}; available: {list_targets(args.fixtures_dir)}",
            file=sys.stderr,
        )
        return 2
    meta = load_fixture(args.fixtures_dir, args.target, "meta")
    telemetry = load_fixture(args.fixtures_dir, args.target, "telemetry")
    scope = ScopeValidator.from_lists(
        meta["scope"]["allowed_domains"], meta["scope"]["allowed_cidrs"]
    )

    engine = create_db_engine(args.db or settings.database_url)
    init_db(engine)
    project_id = f"bench-{args.target.lower()}"
    ensure_project(engine, project_id, f"Benchmark {args.target}", ScopeConfig(**meta["scope"]))
    audit_session = create_audit_session(engine, project_id)

    try:
        provider = make_provider(settings, name=args.provider)
    except (ValueError, LLMError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if provider.name in ("gemini", "xai", "groq"):
        vendor = {"gemini": "Gemini", "xai": "xAI", "groq": "Groq"}[provider.name]
        print(
            f"note: using the REAL {vendor} API (sanitised telemetry leaves this machine).",
            file=sys.stderr,
        )

    async def emit(type_: MessageType, payload: dict[str, Any]) -> None:
        if not args.verbose:
            return
        if type_ is MessageType.AGENT_THOUGHT:
            print(f"[thought r{payload['round']}] {payload['text']}")
        elif type_ is MessageType.TOOL_CALL:
            print(f"[call]    {payload['tool']}")
        elif type_ is MessageType.TOOL_RESULT:
            print(f"[result]  {payload['tool']}: {payload['status']}")
        elif type_ is MessageType.REVIEW_CARD:
            print(f"[card]    {payload['cve_id']} confidence {payload['confidence']:.2f}")

    loop = AgentLoop(
        engine=engine,
        settings=settings,
        provider=provider,
        scope=scope,
        telemetry=telemetry,
        project_id=project_id,
        session_id=audit_session.id,
        emit=emit,
        target=args.target,
        recon_mode="fixture",
        fixtures_dir=args.fixtures_dir,
    )
    print(
        f"target {args.target}: {meta['name']}   provider: {provider.name}   "
        f"session: {audit_session.id}"
    )
    result = await loop.run()
    _print_result(result, args.top)
    engine.dispose()
    return 0 if result.status == "completed" else 1


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return asyncio.run(run(args))
    except FixtureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

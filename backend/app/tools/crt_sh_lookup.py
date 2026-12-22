"""crt_sh_lookup - names and certificates that Certificate Transparency logs recorded for a domain.

Live mode asks crt.sh (``app/clients/crtsh_client.py``, through the egress guard); the target's
domain is only a search term. Fixture mode reads ``evaluation/fixtures/<target>/crtsh.json``.
Every name is tagged ``in_scope`` / ``out_of_scope`` with the project scope. Out-of-scope names are
reported and left alone: nothing in the system ever follows them.
"""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.clients.crtsh_client import CrtShClient, CrtShError
from app.recon.fixtures import FixtureError, load_fixture
from app.recon.parsers import parse_crtsh, tag_scope
from app.scope import ScopeValidator
from app.tools.registry import ToolInput, ToolOutput, ToolSpec
from app.tools.runtime import get_runtime

NAME = "crt_sh_lookup"


class CrtShInput(ToolInput):
    domain: str = Field(min_length=1, max_length=253)

    def scope_targets(self) -> list[str]:
        return [self.domain]


class Certificate(BaseModel):
    id: int
    common_name: str
    name_value: str
    issuer: str
    not_before: datetime | None = None
    not_after: datetime | None = None


class NameEntry(BaseModel):
    name: str
    in_scope: bool


class CrtShOutput(ToolOutput):
    names: list[NameEntry] = Field(default_factory=list)
    subdomains: list[str] = Field(default_factory=list)
    """The in-scope names only (a convenience view of ``names``)."""
    wildcards: list[str] = Field(default_factory=list)
    out_of_scope_count: int = 0
    certificates: list[Certificate] = Field(default_factory=list)
    rows_skipped: int = 0
    names_dropped: int = 0
    queried_at: datetime | None = None


async def crt_sh_lookup(args: CrtShInput) -> CrtShOutput:
    runtime = get_runtime()
    now = datetime.now(UTC)
    if runtime.recon_mode == "fixture":
        source = f"fixture:{runtime.fixture_target}/crtsh.json"
        if runtime.fixture_target is None:
            return CrtShOutput(
                status="error",
                message="fixture mode needs a fixture target",
                source=source,
                mode="fixture",
                fetched_at=now,
            )
        try:
            raw = load_fixture(runtime.fixtures_dir, runtime.fixture_target, "crtsh")
        except FixtureError as exc:
            return CrtShOutput(
                status="error", message=str(exc), source=source, mode="fixture", fetched_at=now
            )
    else:
        source = "crt.sh"
        client = CrtShClient()
        try:
            raw = await run_in_threadpool(client.search, args.domain)
        except CrtShError as exc:
            return CrtShOutput(
                status="error",
                message=f"crt.sh lookup failed: {exc}",
                source=source,
                mode="live",
                fetched_at=now,
            )
        finally:
            client.close()

    parsed = parse_crtsh(raw)
    scope = runtime.scope or ScopeValidator.from_lists([], [])
    tagged = tag_scope(parsed.names, scope)
    return CrtShOutput(
        status="ok",
        source=source,
        mode=runtime.recon_mode,  # type: ignore[arg-type]
        fetched_at=now,
        queried_at=now,
        names=[NameEntry(name=n, in_scope=ok) for n, ok in tagged],
        subdomains=[n for n, ok in tagged if ok],
        wildcards=parsed.wildcards,
        out_of_scope_count=sum(1 for _, ok in tagged if not ok),
        certificates=[
            Certificate(
                id=c.id,
                common_name=c.common_name,
                name_value=c.name_value,
                issuer=c.issuer,
                not_before=c.not_before,
                not_after=c.not_after,
            )
            for c in parsed.certificates
        ],
        rows_skipped=parsed.rows_skipped,
        names_dropped=parsed.names_dropped,
        message="Out-of-scope names are listed for information only and are never followed."
        if any(not ok for _, ok in tagged)
        else None,
    )


SPEC = ToolSpec(
    name=NAME,
    description=(
        "List hostnames and certificates that public Certificate Transparency logs recorded for a "
        "domain. Queries crt.sh, never the domain itself; out-of-scope names are only reported."
    ),
    read_only=True,
    sends_packets_to_target=False,
    input_model=CrtShInput,
    output_model=CrtShOutput,
    handler=crt_sh_lookup,
    data_sources=("crt.sh Certificate Transparency search", "recorded fixtures (fixture mode)"),
)

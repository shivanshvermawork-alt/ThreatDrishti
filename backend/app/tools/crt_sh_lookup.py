"""crt_sh_lookup - STUB (Phase 1). Real implementation arrives in Phase 2.

Phase 2 reads crt.sh through the approved client module only; the target itself is never contacted.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from app.tools.registry import ToolInput, ToolOutput, ToolSpec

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
    not_before: datetime
    not_after: datetime


class CrtShOutput(ToolOutput):
    subdomains: list[str] = Field(default_factory=list)
    certificates: list[Certificate] = Field(default_factory=list)
    queried_at: datetime | None = None


async def crt_sh_lookup(args: CrtShInput) -> CrtShOutput:
    return CrtShOutput(
        status="not_implemented",
        message=ToolOutput.NOT_IMPLEMENTED_MESSAGE.format(tool=NAME),
    )


SPEC = ToolSpec(
    name=NAME,
    description=(
        "List hostnames and certificates that public Certificate Transparency logs recorded for a "
        "domain. Queries crt.sh, never the domain itself."
    ),
    read_only=True,
    sends_packets_to_target=False,
    input_model=CrtShInput,
    output_model=CrtShOutput,
    handler=crt_sh_lookup,
    data_sources=("crt.sh Certificate Transparency search",),
)

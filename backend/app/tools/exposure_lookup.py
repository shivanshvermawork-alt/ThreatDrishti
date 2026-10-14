"""exposure_lookup - STUB (Phase 1). Real implementation arrives in Phase 2.

Reads what Shodan/Censys already indexed. It is a database lookup at the provider, not a scan.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.tools.registry import ToolInput, ToolOutput, ToolSpec

NAME = "exposure_lookup"


class ExposureInput(ToolInput):
    host: str = Field(min_length=1, max_length=253)
    provider: Literal["shodan", "censys", "auto"] = "auto"

    def scope_targets(self) -> list[str]:
        return [self.host]


class IndexedService(BaseModel):
    port: int = Field(ge=1, le=65535)
    transport: Literal["tcp", "udp"] = "tcp"
    service: str | None = None
    product: str | None = None
    version: str | None = None
    cpe: str | None = None


class ExposureOutput(ToolOutput):
    ip: str | None = None
    provider: str | None = None
    last_seen: datetime | None = None
    services: list[IndexedService] = Field(default_factory=list)
    note: str | None = None


async def exposure_lookup(args: ExposureInput) -> ExposureOutput:
    return ExposureOutput(
        status="not_implemented",
        message=ToolOutput.NOT_IMPLEMENTED_MESSAGE.format(tool=NAME),
    )


SPEC = ToolSpec(
    name=NAME,
    description=(
        "Report the services that Shodan or Censys have already indexed for a host. Reads the "
        "provider's stored data; the host itself is never contacted."
    ),
    read_only=True,
    sends_packets_to_target=False,
    input_model=ExposureInput,
    output_model=ExposureOutput,
    handler=exposure_lookup,
    data_sources=("Shodan REST API", "Censys REST API"),
)

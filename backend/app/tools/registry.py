"""The tool registry: the single gate between the agent and anything that can touch the world.

Rules enforced at registration time (docs/SPEC.md section 2):
  1. the tool must be declared ``read_only=True`` and ``sends_packets_to_target=False``;
  2. neither its name nor its description may contain a forbidden verb;
  3. its name must be one of the four whitelisted names;
  4. no duplicates, and the registry is frozen after start-up so nothing can be added at runtime.

At call time, every target in the input is checked against the project scope first.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from app.scope import ScopeValidator

# Exactly these four tools exist. Changing this set means changing docs/SPEC.md and the tests.
ALLOWED_TOOL_NAMES: frozenset[str] = frozenset(
    {"fingerprint_technologies", "crt_sh_lookup", "exposure_lookup", "nvd_cve_search"}
)

# Matched case-insensitively as substrings of the tool name and description. Deliberately blunt:
# a false positive costs a reworded sentence, a false negative costs the safety contract.
FORBIDDEN_VERBS: tuple[str, ...] = (
    "exploit",
    "attack",
    "inject",
    "fuzz",
    "brute",
    "scan_ports",
    "write",
    "delete",
    "shell",
    "execute",
    "payload",
)

_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{2,63}$")

ToolStatus = Literal["ok", "not_implemented", "error"]


class ToolRegistryError(Exception):
    """Base class for registry violations."""


class ForbiddenToolError(ToolRegistryError):
    """A tool broke a registration rule (not read-only, forbidden verb, not whitelisted...)."""


class UnknownToolError(ToolRegistryError):
    """The requested tool is not registered."""


class ToolInputError(ToolRegistryError):
    """Arguments did not match the tool's input schema."""


class ToolInput(BaseModel):
    """Base class for tool inputs. Unknown arguments are rejected."""

    model_config = ConfigDict(extra="forbid")

    def scope_targets(self) -> list[str]:
        """Hosts/URLs in this input that must be in scope before the tool may run."""
        return []


ToolMode = Literal["local", "fixture", "live"]


class ToolOutput(BaseModel):
    """Common envelope of every tool result (docs/SPEC.md section 2).

    ``source`` names where the data came from, ``mode`` says whether it was computed locally, read
    from a recorded fixture or fetched live, and ``fetched_at`` is when that happened.
    """

    status: ToolStatus = "ok"
    message: str | None = None
    source: str = ""
    mode: ToolMode = "local"
    fetched_at: datetime | None = None

    NOT_IMPLEMENTED_MESSAGE: ClassVar[str] = "{tool} is not implemented yet (planned for Phase 2)."


Handler = Callable[[Any], Awaitable[Any]]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    description: str
    read_only: bool
    sends_packets_to_target: bool
    input_model: type[ToolInput]
    output_model: type[ToolOutput]
    handler: Handler
    data_sources: tuple[str, ...]


def find_forbidden_verbs(*texts: str) -> list[str]:
    """Return the forbidden verbs found in any of ``texts`` (case-insensitive, substring)."""
    haystack = " ".join(texts).lower().replace("-", "_").replace(" ", "_")
    return [verb for verb in FORBIDDEN_VERBS if verb in haystack]


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}
        self._frozen = False

    # ----------------------------------------------------------------- registration

    def register(self, spec: ToolSpec) -> None:
        if self._frozen:
            raise ForbiddenToolError(
                "the tool registry is frozen; tools cannot be added at runtime"
            )
        if spec.read_only is not True:
            raise ForbiddenToolError(f"tool {spec.name!r} is not declared read-only")
        if spec.sends_packets_to_target is not False:
            raise ForbiddenToolError(f"tool {spec.name!r} may send packets to a target")
        if not _NAME_PATTERN.match(spec.name):
            raise ForbiddenToolError(f"tool name {spec.name!r} is not a valid snake_case name")
        hits = find_forbidden_verbs(spec.name, spec.description)
        if hits:
            raise ForbiddenToolError(f"tool {spec.name!r} contains forbidden verb(s): {hits}")
        if spec.name not in ALLOWED_TOOL_NAMES:
            raise ForbiddenToolError(f"tool {spec.name!r} is not on the whitelist")
        if spec.name in self._tools:
            raise ForbiddenToolError(f"tool {spec.name!r} is already registered")
        self._tools[spec.name] = spec

    def freeze(self) -> None:
        self._frozen = True

    @property
    def frozen(self) -> bool:
        return self._frozen

    # ----------------------------------------------------------------- lookup

    @property
    def whitelist(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))

    def get(self, name: str) -> ToolSpec:
        try:
            return self._tools[name]
        except KeyError:
            raise UnknownToolError(
                f"unknown tool {name!r}; allowed: {list(self.whitelist)}"
            ) from None

    def specs(self) -> tuple[ToolSpec, ...]:
        return tuple(self._tools[name] for name in self.whitelist)

    def describe(self) -> list[dict[str, Any]]:
        """Machine-readable catalogue (names, descriptions, JSON schemas) for the agent prompt."""
        return [
            {
                "name": spec.name,
                "description": spec.description,
                "read_only": spec.read_only,
                "data_sources": list(spec.data_sources),
                "input_schema": spec.input_model.model_json_schema(),
                "output_schema": spec.output_model.model_json_schema(),
            }
            for spec in self.specs()
        ]

    # ----------------------------------------------------------------- invocation

    async def call(
        self, name: str, arguments: Mapping[str, Any], *, scope: ScopeValidator
    ) -> ToolOutput:
        """Validate arguments, enforce scope on every target, then run the handler."""
        spec = self.get(name)
        try:
            parsed = spec.input_model.model_validate(dict(arguments))
        except ValidationError as exc:
            raise ToolInputError(
                f"invalid arguments for {name}: {exc.error_count()} error(s)"
            ) from exc
        for target in parsed.scope_targets():
            scope.require(target)  # raises OutOfScopeError before anything runs
        result = await spec.handler(parsed)
        if not isinstance(result, spec.output_model):
            raise ToolRegistryError(f"tool {name!r} returned an unexpected result type")
        return result


def build_default_registry() -> ToolRegistry:
    """Register the four whitelisted tools and freeze the registry."""
    # Imported here so the tool modules can import ToolSpec/ToolInput from this module.
    from app.tools.crt_sh_lookup import SPEC as CRT_SH
    from app.tools.exposure_lookup import SPEC as EXPOSURE
    from app.tools.fingerprint_technologies import SPEC as FINGERPRINT
    from app.tools.nvd_cve_search import SPEC as NVD

    registry = ToolRegistry()
    for spec in (FINGERPRINT, CRT_SH, EXPOSURE, NVD):
        registry.register(spec)
    registry.freeze()
    return registry


_default_registry: ToolRegistry | None = None


def get_registry() -> ToolRegistry:
    global _default_registry  # noqa: PLW0603 - process-wide singleton, built once
    if _default_registry is None:
        _default_registry = build_default_registry()
    return _default_registry

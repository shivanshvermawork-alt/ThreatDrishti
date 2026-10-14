"""Behavioural tests for the tool registry (the structural contract: test_safety_contracts)."""

from __future__ import annotations

from typing import Any

import pytest

from app.scope import OutOfScopeError, ScopeValidator
from app.tools.crt_sh_lookup import SPEC as CRT_SH_SPEC
from app.tools.registry import (
    ALLOWED_TOOL_NAMES,
    FORBIDDEN_VERBS,
    ForbiddenToolError,
    ToolInput,
    ToolInputError,
    ToolOutput,
    ToolRegistry,
    ToolSpec,
    UnknownToolError,
    build_default_registry,
    find_forbidden_verbs,
    get_registry,
)


class _In(ToolInput):
    pass


async def _handler(args: Any) -> ToolOutput:
    return ToolOutput()


def make_spec(**overrides: Any) -> ToolSpec:
    values: dict[str, Any] = {
        "name": "nvd_cve_search",
        "description": "Looks up CVEs in the local database.",
        "read_only": True,
        "sends_packets_to_target": False,
        "input_model": _In,
        "output_model": ToolOutput,
        "handler": _handler,
        "data_sources": ("test",),
    }
    values.update(overrides)
    return ToolSpec(**values)


class TestRegistration:
    def test_valid_whitelisted_tool_is_accepted(self) -> None:
        registry = ToolRegistry()
        registry.register(make_spec())
        assert registry.whitelist == ("nvd_cve_search",)

    def test_non_read_only_is_rejected(self) -> None:
        with pytest.raises(ForbiddenToolError, match="read-only"):
            ToolRegistry().register(make_spec(read_only=False))

    def test_tool_that_may_contact_target_is_rejected(self) -> None:
        with pytest.raises(ForbiddenToolError, match="packets"):
            ToolRegistry().register(make_spec(sends_packets_to_target=True))

    @pytest.mark.parametrize("verb", FORBIDDEN_VERBS)
    def test_forbidden_verb_in_name_is_rejected(self, verb: str) -> None:
        with pytest.raises(ForbiddenToolError, match="forbidden verb"):
            ToolRegistry().register(make_spec(name=f"run_{verb}_tool"))

    @pytest.mark.parametrize("verb", FORBIDDEN_VERBS)
    def test_forbidden_verb_in_description_is_rejected(self, verb: str) -> None:
        spec = make_spec(description=f"Handy helper that can {verb.replace('_', ' ')} things.")
        with pytest.raises(ForbiddenToolError, match="forbidden verb"):
            ToolRegistry().register(spec)

    @pytest.mark.parametrize(
        "description",
        [
            "Will EXPLOIT hosts",
            "brute-force logins",
            "scan ports quickly",
            "runs a Shell",
            "send PayLoad",
        ],
    )
    def test_forbidden_verbs_match_case_and_separator_insensitively(self, description: str) -> None:
        assert find_forbidden_verbs(description) != []

    def test_name_outside_whitelist_is_rejected_even_when_harmless(self) -> None:
        with pytest.raises(ForbiddenToolError, match="whitelist"):
            ToolRegistry().register(make_spec(name="harmless_helper"))

    def test_duplicate_is_rejected(self) -> None:
        registry = ToolRegistry()
        registry.register(make_spec())
        with pytest.raises(ForbiddenToolError, match="already registered"):
            registry.register(make_spec())

    @pytest.mark.parametrize("name", ["Bad-Name", "1abc", "a", "has space"])
    def test_malformed_names_are_rejected(self, name: str) -> None:
        with pytest.raises(ForbiddenToolError):
            ToolRegistry().register(make_spec(name=name))

    def test_frozen_registry_rejects_registration(self) -> None:
        registry = ToolRegistry()
        registry.freeze()
        with pytest.raises(ForbiddenToolError, match="frozen"):
            registry.register(make_spec())

    def test_default_registry_is_frozen_so_nothing_can_be_added_later(self) -> None:
        with pytest.raises(ForbiddenToolError, match="frozen"):
            get_registry().register(make_spec(name="crt_sh_lookup"))

    def test_every_allowed_name_has_a_registered_tool(self) -> None:
        assert set(build_default_registry().whitelist) == set(ALLOWED_TOOL_NAMES)


class TestLookupAndDescribe:
    def test_unknown_tool(self) -> None:
        with pytest.raises(UnknownToolError, match="nmap_scan"):
            build_default_registry().get("nmap_scan")

    def test_describe_exposes_schemas_for_the_agent(self) -> None:
        catalogue = {entry["name"]: entry for entry in build_default_registry().describe()}
        assert set(catalogue) == set(ALLOWED_TOOL_NAMES)
        for entry in catalogue.values():
            assert entry["read_only"] is True
            assert entry["input_schema"]["type"] == "object"
            assert "status" in entry["output_schema"]["properties"]


class TestCalling:
    SCOPE = ScopeValidator.from_lists(["example.com"], ["10.0.0.0/24"])

    @pytest.mark.parametrize(
        ("tool", "args"),
        [
            ("fingerprint_technologies", {"url": "https://example.com/"}),
            ("crt_sh_lookup", {"domain": "example.com"}),
            ("exposure_lookup", {"host": "10.0.0.5"}),
            ("nvd_cve_search", {"vendor": "apache", "product": "http_server", "version": "2.4.49"}),
        ],
    )
    async def test_every_stub_returns_a_clear_not_implemented_result(
        self, tool: str, args: dict[str, Any]
    ) -> None:
        result = await build_default_registry().call(tool, args, scope=self.SCOPE)
        assert result.status == "not_implemented"
        assert result.message is not None
        assert tool in result.message
        assert "not implemented" in result.message.lower()

    @pytest.mark.parametrize(
        ("tool", "args"),
        [
            ("fingerprint_technologies", {"url": "https://evil-example.com/"}),
            ("crt_sh_lookup", {"domain": "evil.io"}),
            ("exposure_lookup", {"host": "8.8.8.8"}),
        ],
    )
    async def test_out_of_scope_targets_are_refused_before_the_handler_runs(
        self, tool: str, args: dict[str, Any]
    ) -> None:
        with pytest.raises(OutOfScopeError):
            await build_default_registry().call(tool, args, scope=self.SCOPE)

    async def test_empty_scope_refuses_everything_that_names_a_target(self) -> None:
        with pytest.raises(OutOfScopeError):
            await build_default_registry().call(
                "crt_sh_lookup", {"domain": "example.com"}, scope=ScopeValidator.from_lists([], [])
            )

    async def test_unknown_tool_cannot_be_called(self) -> None:
        with pytest.raises(UnknownToolError):
            await build_default_registry().call("run_nmap", {}, scope=self.SCOPE)

    async def test_extra_arguments_are_rejected(self) -> None:
        with pytest.raises(ToolInputError):
            await build_default_registry().call(
                "crt_sh_lookup", {"domain": "example.com", "recurse": True}, scope=self.SCOPE
            )

    async def test_missing_arguments_are_rejected(self) -> None:
        with pytest.raises(ToolInputError):
            await build_default_registry().call(
                "nvd_cve_search", {"vendor": "apache"}, scope=self.SCOPE
            )

    def test_input_schemas_reject_unknown_fields(self) -> None:
        assert CRT_SH_SPEC.input_model.model_config.get("extra") == "forbid"

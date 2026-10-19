"""SAFETY CONTRACTS - the backbone test file. Read docs/SPEC.md sections 2 and 8 first.

These tests fail the build if the codebase ever gains a way to touch a target:

  A. The tool registry holds exactly four tools, all read-only, none with a forbidden verb, and
     the set matches docs/SPEC.md.
  B. No module under backend/app imports process-spawning, raw-socket or scanner libraries.
  C. No module under backend/app imports an HTTP client, EXCEPT the explicitly approved client
     modules for NVD, crt.sh and Shodan/Censys (which do not exist yet - they arrive in Phase 2).
  D. No module under backend/app calls eval/exec/os.system-style escape hatches.

Do not loosen these tests to make a change pass. If a legitimate need appears, update docs/SPEC.md
first, then the constants below, in the same change, and explain why in the commit message.

Limits, stated honestly: the source scan is an AST tripwire plus code-review aid, not a sandbox.
It catches accidental and lazy violations; it cannot stop an author who obfuscates imports.
The scanner's own behaviour is tested in `TestScannerCatchesViolations` so it cannot silently rot.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

from app.tools.registry import (
    ALLOWED_TOOL_NAMES,
    FORBIDDEN_VERBS,
    build_default_registry,
    find_forbidden_verbs,
)

BACKEND_APP = Path(__file__).resolve().parents[1] / "app"
SPEC_PATH = Path(__file__).resolve().parents[2] / "docs" / "SPEC.md"

# ---------------------------------------------------------------------------------------------
# The contract itself. Hard-coded on purpose: these literals are what a reviewer must approve.
# ---------------------------------------------------------------------------------------------

EXPECTED_TOOLS = frozenset(
    {"fingerprint_technologies", "crt_sh_lookup", "exposure_lookup", "nvd_cve_search"}
)

EXPECTED_FORBIDDEN_VERBS = frozenset(
    {
        "exploit", "attack", "inject", "fuzz", "brute", "scan_ports",
        "write", "delete", "shell", "execute", "payload",
    }
)  # fmt: skip

# Never importable anywhere in backend/app (process execution, sockets, scanners, remote shells).
FORBIDDEN_IMPORTS = frozenset(
    {
        "subprocess", "asyncio.subprocess", "multiprocessing", "pty", "pexpect", "sh", "plumbum",
        "socket", "socketserver", "ssl", "select", "selectors",
        "scapy", "nmap", "masscan", "pynmap", "impacket", "pwn", "pwntools", "shodan_scanner",
        "paramiko", "asyncssh", "telnetlib", "ftplib", "smtplib", "poplib", "imaplib",
        "ctypes",
    }
)  # fmt: skip

# HTTP-capable libraries: forbidden everywhere EXCEPT in APPROVED_HTTP_CLIENT_MODULES.
HTTP_CLIENT_IMPORTS = frozenset(
    {
        "httpx", "requests", "aiohttp", "urllib3", "urllib.request", "http.client", "websockets",
        "websocket", "pycurl", "httplib2", "treq", "xmlrpc.client", "urllib", "http",
        "httpx2", "httpcore", "httpcore2",  # transports of the openai SDK: never imported directly
    }
)  # fmt: skip
# Bare "urllib" / "http" are only flagged when used as a whole-module import, because
# `from urllib.parse import urlsplit` and `from http import HTTPStatus` are harmless.
HTTP_BARE_ONLY = frozenset({"urllib", "http"})

# The ONLY files allowed to import an HTTP client. Paths are relative to backend/app.
# Each talks to one fixed, documented API host. None exists yet (Phase 2).
APPROVED_HTTP_CLIENT_MODULES = frozenset(
    {
        "clients/egress.py",  # the single guarded wrapper every client goes through (Phase 3)
        "clients/nvd_client.py",
        "clients/crtsh_client.py",
        "clients/shodan_client.py",
        "clients/censys_client.py",
        "clients/kev_client.py",  # CISA KEV (Item 2)
        "clients/epss_client.py",  # FIRST EPSS (Item 2)
    }
)  # fmt: skip

# Each LLM vendor SDK (it brings its own HTTP transport) may be imported in exactly one module,
# the provider module that owns that vendor's calls. Keys are top-level package names; values are
# paths relative to backend/app. Nothing else may import them.
LLM_SDK_MODULES = {
    "google": "agent/llm/gemini.py",  # google-genai
    # the openai SDK, shared by the xAI and Groq providers (thin subclasses in xai.py / groq.py)
    "openai": "agent/llm/openai_compat.py",
}

FORBIDDEN_CALLS = frozenset(
    {
        "eval", "exec", "__import__", "os.system", "os.popen", "os.fork", "os.execv", "os.execl",
        "os.execve", "os.execvp", "os.execlp", "os.spawnl", "os.spawnv", "os.startfile",
        "importlib.import_module", "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
    }
)  # fmt: skip


# ---------------------------------------------------------------------------------------------
# Scanner (pure functions over source text so they can be tested with hostile samples)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Violation:
    rule: str
    detail: str
    line: int

    def __str__(self) -> str:
        return f"[{self.rule}] line {self.line}: {self.detail}"


def _dotted(node: ast.AST) -> str | None:
    """'os.system' for an Attribute/Name chain, else None."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _imported_names(tree: ast.AST) -> list[tuple[str, int, bool]]:
    """Every imported dotted name as (name, line, is_bare_module_import)."""
    found: list[tuple[str, int, bool]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((alias.name, node.lineno, True))
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.append((node.module, node.lineno, False))
            for alias in node.names:  # `from asyncio import subprocess` -> asyncio.subprocess
                found.append((f"{node.module}.{alias.name}", node.lineno, False))
    return found


def _prefixes(dotted: str) -> list[str]:
    parts = dotted.split(".")
    return [".".join(parts[: i + 1]) for i in range(len(parts))]


def scan_source(source: str, relative_path: str) -> list[Violation]:
    """Return every safety violation found in ``source`` (a module at ``relative_path``)."""
    tree = ast.parse(source)
    violations: list[Violation] = []
    http_allowed = relative_path in APPROVED_HTTP_CLIENT_MODULES

    for name, line, bare in _imported_names(tree):
        owner = LLM_SDK_MODULES.get(name.split(".")[0])
        if owner is not None and relative_path != owner:
            violations.append(Violation("llm-sdk-outside-provider-module", name, line))
        for prefix in _prefixes(name):
            if prefix in FORBIDDEN_IMPORTS:
                violations.append(Violation("forbidden-import", name, line))
                break
        if http_allowed:
            continue
        for prefix in _prefixes(name):
            if prefix in HTTP_CLIENT_IMPORTS and (
                prefix not in HTTP_BARE_ONLY or (bare and prefix == name)
            ):
                violations.append(Violation("http-client-outside-approved-module", name, line))
                break

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            target = _dotted(node.func)
            if target in FORBIDDEN_CALLS:
                violations.append(Violation("forbidden-call", f"{target}()", node.lineno))
    return violations


def all_app_modules() -> list[Path]:
    return sorted(p for p in BACKEND_APP.rglob("*.py") if "__pycache__" not in p.parts)


def scan_all() -> dict[str, list[Violation]]:
    results: dict[str, list[Violation]] = {}
    for path in all_app_modules():
        relative = path.relative_to(BACKEND_APP).as_posix()
        found = scan_source(path.read_text(encoding="utf-8"), relative)
        if found:
            results[relative] = found
    return results


# ---------------------------------------------------------------------------------------------
# A. The registry
# ---------------------------------------------------------------------------------------------


class TestToolRegistryContract:
    def test_constants_match_the_written_contract(self) -> None:
        assert frozenset(ALLOWED_TOOL_NAMES) == EXPECTED_TOOLS
        assert frozenset(FORBIDDEN_VERBS) == EXPECTED_FORBIDDEN_VERBS

    def test_registry_contains_exactly_the_four_whitelisted_tools(self) -> None:
        registry = build_default_registry()
        assert set(registry.whitelist) == EXPECTED_TOOLS
        assert len(registry.whitelist) == 4

    def test_every_tool_is_marked_read_only_and_sends_no_packets_to_targets(self) -> None:
        for spec in build_default_registry().specs():
            assert spec.read_only is True, spec.name
            assert spec.sends_packets_to_target is False, spec.name

    def test_no_tool_name_or_description_contains_a_forbidden_verb(self) -> None:
        for spec in build_default_registry().specs():
            assert find_forbidden_verbs(spec.name, spec.description) == [], spec.name

    def test_registry_is_frozen_after_startup(self) -> None:
        assert build_default_registry().frozen is True

    def test_spec_document_lists_exactly_the_same_tools(self) -> None:
        """docs/SPEC.md and the code must not drift apart."""
        spec_text = SPEC_PATH.read_text(encoding="utf-8")
        documented = set(re.findall(r"^### Tool: `([a-z_]+)`", spec_text, flags=re.MULTILINE))
        assert documented == EXPECTED_TOOLS

    def test_spec_document_lists_the_same_forbidden_verbs(self) -> None:
        spec_text = SPEC_PATH.read_text(encoding="utf-8")
        for verb in EXPECTED_FORBIDDEN_VERBS:
            assert f"`{verb}`" in spec_text, f"SPEC.md does not mention forbidden verb {verb!r}"


# ---------------------------------------------------------------------------------------------
# B, C, D. Source scan of backend/app
# ---------------------------------------------------------------------------------------------


class TestSourceScan:
    def test_scan_actually_sees_the_app_modules(self) -> None:
        """Guards against the scan silently covering nothing (wrong path, renamed folder)."""
        names = {p.relative_to(BACKEND_APP).as_posix() for p in all_app_modules()}
        assert {"main.py", "ws.py", "scope.py", "security.py", "tools/registry.py"} <= names
        assert len(names) >= 15

    def test_no_forbidden_imports_or_calls_anywhere_in_backend_app(self) -> None:
        violations = scan_all()
        report = "\n".join(f"  {path}: {v}" for path, found in violations.items() for v in found)
        assert not violations, f"safety contract violated:\n{report}"

    def test_approved_http_client_list_is_exactly_the_documented_seven(self) -> None:
        assert {
            "clients/egress.py",
            "clients/nvd_client.py",
            "clients/crtsh_client.py",
            "clients/shodan_client.py",
            "clients/censys_client.py",
            "clients/kev_client.py",
            "clients/epss_client.py",
        } == APPROVED_HTTP_CLIENT_MODULES

    def test_every_approved_client_exists_and_nothing_else_is_an_http_module(self) -> None:
        existing = {
            p.relative_to(BACKEND_APP).as_posix()
            for p in all_app_modules()
            if p.relative_to(BACKEND_APP).as_posix() in APPROVED_HTTP_CLIENT_MODULES
        }
        assert existing == APPROVED_HTTP_CLIENT_MODULES

    def test_no_module_outside_clients_imports_an_http_library(self) -> None:
        """Phase 3 contract: HTTP libraries are importable only under backend/app/clients/."""
        for path in all_app_modules():
            relative = path.relative_to(BACKEND_APP).as_posix()
            found = [v for v in scan_source(path.read_text(encoding="utf-8"), relative)
                     if v.rule == "http-client-outside-approved-module"]  # fmt: skip
            assert not found, f"{relative}: {found}"
            if not relative.startswith("clients/"):
                assert "httpx" not in path.read_text(encoding="utf-8").replace("httpx2", ""), (
                    f"{relative} mentions httpx outside clients/"
                )

    def test_only_egress_constructs_an_http_client(self) -> None:
        """Clients must go through EgressClient; only egress.py may build httpx.Client."""
        for path in all_app_modules():
            relative = path.relative_to(BACKEND_APP).as_posix()
            if relative == "clients/egress.py":
                continue
            assert "httpx.Client(" not in path.read_text(encoding="utf-8"), relative
            assert "httpx.AsyncClient(" not in path.read_text(encoding="utf-8"), relative


class TestLlmSdkPins:
    """Each LLM vendor SDK is importable in exactly one provider module."""

    def test_the_pin_is_exactly_the_two_provider_modules(self) -> None:
        assert LLM_SDK_MODULES == {
            "google": "agent/llm/gemini.py",
            "openai": "agent/llm/openai_compat.py",
        }
        for relative in LLM_SDK_MODULES.values():
            assert (BACKEND_APP / relative).is_file(), relative

    def test_each_sdk_is_really_imported_by_its_own_module(self) -> None:
        for package, relative in LLM_SDK_MODULES.items():
            tree = ast.parse((BACKEND_APP / relative).read_text(encoding="utf-8"))
            roots = {name.split(".")[0] for name, _line, _bare in _imported_names(tree)}
            assert package in roots, f"{relative} no longer imports {package}"

    def test_no_other_app_module_imports_an_llm_sdk(self) -> None:
        for path in all_app_modules():
            relative = path.relative_to(BACKEND_APP).as_posix()
            found = [
                v
                for v in scan_source(path.read_text(encoding="utf-8"), relative)
                if v.rule == "llm-sdk-outside-provider-module"
            ]
            assert not found, f"{relative}: {found}"

    @pytest.mark.parametrize(
        "relative", ["agent/llm/openai_compat.py", "agent/llm/xai.py", "agent/llm/groq.py"]
    )
    def test_the_openai_provider_modules_import_no_http_library_of_their_own(
        self, relative: str
    ) -> None:
        source = (BACKEND_APP / relative).read_text(encoding="utf-8")
        assert scan_source(source, relative) == []
        roots = {n.split(".")[0] for n, _l, _b in _imported_names(ast.parse(source))}
        assert not roots & {"httpx", "httpx2", "httpcore", "httpcore2", "requests", "aiohttp"}
        assert "httpx" not in source

    @pytest.mark.parametrize("relative", ["agent/llm/xai.py", "agent/llm/groq.py"])
    def test_the_vendor_subclasses_do_not_import_the_sdk_themselves(self, relative: str) -> None:
        """They reuse openai_compat.py: the SDK import stays in exactly one place."""
        source = (BACKEND_APP / relative).read_text(encoding="utf-8")
        roots = {n.split(".")[0] for n, _l, _b in _imported_names(ast.parse(source))}
        assert "openai" not in roots
        assert scan_source("from openai import AsyncOpenAI", relative) != []

    @pytest.mark.parametrize(
        "source",
        [
            "from openai import AsyncOpenAI",
            "import openai",
            "import openai.types",
            "from openai.types.chat import ChatCompletion",
            "def f():\n    from openai import AsyncOpenAI",
            "import google.genai",
            "from google import genai",
            "from google.genai import types",
        ],
    )
    def test_an_sdk_import_is_flagged_outside_its_provider_module(self, source: str) -> None:
        for path in ("agent/loop.py", "agent/llm/factory.py", "clients/nvd_client.py", "main.py"):
            found = scan_source(source, path)
            assert any(v.rule == "llm-sdk-outside-provider-module" for v in found), (path, source)

    def test_each_sdk_is_allowed_only_in_its_own_module(self) -> None:
        assert scan_source("from openai import AsyncOpenAI", "agent/llm/openai_compat.py") == []
        assert scan_source("from google import genai", "agent/llm/gemini.py") == []
        # the two provider modules must not borrow each other's SDK
        assert scan_source("from openai import AsyncOpenAI", "agent/llm/gemini.py") != []
        assert scan_source("from google import genai", "agent/llm/openai_compat.py") != []

    def test_the_provider_module_is_not_an_http_pass(self) -> None:
        path = "agent/llm/openai_compat.py"
        assert scan_source("import subprocess", path) != []
        assert scan_source("import socket", path) != []
        assert scan_source("import httpx", path) != []
        assert scan_source("import httpx2", path) != []
        assert scan_source("import httpcore", path) != []


# ---------------------------------------------------------------------------------------------
# The scanner itself must catch what it claims to catch
# ---------------------------------------------------------------------------------------------


class TestScannerCatchesViolations:
    @pytest.mark.parametrize(
        "source",
        [
            "import subprocess",
            "import subprocess as sp",
            "from subprocess import run",
            "import socket",
            "from socket import socket",
            "from asyncio import subprocess",
            "import asyncio.subprocess",
            "import scapy.all",
            "from nmap import PortScanner",
            "import paramiko",
            "import multiprocessing",
        ],
    )
    def test_forbidden_imports_are_flagged(self, source: str) -> None:
        found = scan_source(source, "tools/sneaky.py")
        assert [v.rule for v in found][:1] == ["forbidden-import"], source

    @pytest.mark.parametrize(
        "source",
        [
            "import httpx",
            "import requests",
            "import aiohttp",
            "from httpx import AsyncClient",
            "import urllib.request",
            "from urllib.request import urlopen",
            "from urllib import request",
            "import urllib",
            "import http.client",
            "from http import client",
            "import websockets",
        ],
    )
    def test_http_clients_are_flagged_outside_approved_modules(self, source: str) -> None:
        found = scan_source(source, "tools/fingerprint_technologies.py")
        assert any(v.rule == "http-client-outside-approved-module" for v in found), source

    @pytest.mark.parametrize(
        "source",
        [
            "from urllib.parse import urlsplit",
            "from http import HTTPStatus",
            "import ipaddress",
            "import json",
        ],
    )
    def test_harmless_stdlib_imports_are_not_flagged(self, source: str) -> None:
        assert scan_source(source, "scope.py") == []

    @pytest.mark.parametrize("path", sorted(APPROVED_HTTP_CLIENT_MODULES))
    def test_approved_clients_may_import_http_libraries_but_nothing_else(self, path: str) -> None:
        assert scan_source("import httpx", path) == []
        assert scan_source("import subprocess", path) != []  # approval is not a blanket pass
        assert scan_source("import socket", path) != []

    @pytest.mark.parametrize(
        "source",
        [
            "eval('1+1')",
            "exec('x=1')",
            "__import__('subprocess')",
            "import os\nos.system('dir')",
            "import os\nos.popen('dir')",
            "import importlib\nimportlib.import_module('subprocess')",
            "import asyncio\nasyncio.create_subprocess_shell('dir')",
        ],
    )
    def test_dangerous_calls_are_flagged(self, source: str) -> None:
        found = scan_source(source, "tools/sneaky.py")
        assert any(v.rule == "forbidden-call" for v in found), source

    def test_relative_path_cannot_be_spoofed_into_approval(self) -> None:
        assert scan_source("import httpx", "tools/clients/nvd_client.py") != []
        assert scan_source("import httpx", "clients/nvd_client.py.bak") != []

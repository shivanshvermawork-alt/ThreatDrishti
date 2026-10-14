"""The extension and the backend must agree (Phase 5).

* ``extension/tests/golden/telemetry-sample.json`` is what the extension's telemetry builder
  produces (a TypeScript test keeps it in sync); here the backend's own schema, scope validator and
  fingerprint rules are run over it.
* The extension's header allow-list must cover every header the backend's rules look at, or a rule
  would silently never fire on real traffic.
* The manifest rules (no blocking, no <all_urls> as a required permission, no unneeded permission)
  are checked from Python too, so ``pytest`` alone fails the build on a bad manifest.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from app.recon.fingerprint import detect, load_rules
from app.schemas import TelemetryPayload
from app.scope import ScopeValidator

REPO = Path(__file__).resolve().parents[2]
EXTENSION = REPO / "extension"
GOLDEN = EXTENSION / "tests" / "golden" / "telemetry-sample.json"
ALLOWLIST = EXTENSION / "src" / "shared" / "header-allowlist.json"
MANIFEST = EXTENSION / "manifest.json"
FIXTURES = REPO / "evaluation" / "fixtures"


def manifest() -> dict[str, Any]:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- telemetry contract


class TestTelemetryContract:
    def sample(self) -> dict[str, Any]:
        return json.loads(GOLDEN.read_text(encoding="utf-8"))

    def test_the_extension_sample_validates_against_the_backend_schema(self) -> None:
        payload = TelemetryPayload.model_validate(self.sample())  # extra="forbid": no stray keys
        assert payload.remote_ip == "10.20.0.11"
        assert payload.cookie_names == ["JSESSIONID"]
        assert payload.captured_at is not None

    def test_the_sample_has_the_same_keys_as_the_fixtures(self) -> None:
        fixture_keys: set[str] = set()
        for path in FIXTURES.glob("T*/telemetry.json"):
            fixture_keys |= set(json.loads(path.read_text(encoding="utf-8"))["payload"])
        assert set(self.sample()) <= fixture_keys
        assert fixture_keys <= set(TelemetryPayload.model_fields)

    def test_the_sample_is_fingerprinted_like_a_fixture(self) -> None:
        sample = self.sample()
        found = {
            d.tech.id: d.version
            for d in detect(
                sample["headers"],
                sample["script_urls"],
                sample["dom_markers"],
                sample["cookie_names"],
            )
        }
        assert found["apache_httpd"] == "2.4.49"
        assert found["jquery"] == "3.4.1"

    def test_the_sample_carries_no_secrets(self) -> None:
        wire = GOLDEN.read_text(encoding="utf-8")
        for secret in ("do-not-send", "sid=secret", "token=zzz", "#top", "Bearer"):
            assert secret not in wire

    def test_the_url_scope_check_agrees_with_the_extension_on_the_sample(self) -> None:
        scope = ScopeValidator.from_lists(["t1.staging.example.test"], [])
        assert scope.is_in_scope(self.sample()["url"])
        assert not scope.is_in_scope("http://evil-t1.staging.example.test.evil.io/")


class TestHeaderAllowlist:
    def test_covers_every_header_the_rules_read(self) -> None:
        allowed = {h.lower() for h in json.loads(ALLOWLIST.read_text(encoding="utf-8"))["headers"]}
        used = {
            (rule.header_name or "").lower()
            for tech in load_rules()
            for rule in tech.rules
            if rule.source == "header" and rule.header_name
        }
        assert used, "no header rules found: the check looks at nothing"
        assert used <= allowed, (
            f"headers read by rules but dropped by the extension: {used - allowed}"
        )

    def test_never_lists_a_credential_header(self) -> None:
        allowed = {h.lower() for h in json.loads(ALLOWLIST.read_text(encoding="utf-8"))["headers"]}
        forbidden = {
            "cookie",
            "set-cookie",
            "authorization",
            "proxy-authorization",
            "www-authenticate",
            "x-api-key",
            "x-auth-token",
            "x-csrf-token",
            "x-xsrf-token",
        }
        assert not allowed & forbidden


# --------------------------------------------------------------------------- manifest contract

EXPECTED_PERMISSIONS = {"sidePanel", "storage", "webRequest", "scripting"}
FORBIDDEN_PERMISSIONS = {
    "webRequestBlocking",
    "webRequestAuthProvider",
    "declarativeNetRequest",
    "declarativeNetRequestWithHostAccess",
    "declarativeNetRequestFeedback",
    "proxy",
    "debugger",
    "cookies",
    "history",
    "tabs",
    "activeTab",
    "downloads",
    "nativeMessaging",
    "management",
    "webNavigation",
    "browsingData",
    "clipboardRead",
    "<all_urls>",
}


class TestManifestSafety:
    def test_permissions_are_exactly_the_needed_ones(self) -> None:
        assert set(manifest()["permissions"]) == EXPECTED_PERMISSIONS
        assert len(manifest()["permissions"]) == len(EXPECTED_PERMISSIONS)

    def test_no_blocking_or_redirecting_permission_anywhere(self) -> None:
        data = manifest()
        everything = {
            *data.get("permissions", []),
            *data.get("optional_permissions", []),
            *data.get("host_permissions", []),
            *data.get("optional_host_permissions", []),
        }
        assert not everything & FORBIDDEN_PERMISSIONS, everything & FORBIDDEN_PERMISSIONS
        assert "declarative_net_request" not in data

    def test_web_request_blocking_text_is_absent_from_the_manifest_and_the_sources(self) -> None:
        assert "webRequestBlocking" not in MANIFEST.read_text(encoding="utf-8")
        for path in (EXTENSION / "src").rglob("*.ts"):
            text = path.read_text(encoding="utf-8")
            code = re.sub(r"//.*|/\*.*?\*/", "", text, flags=re.S)  # comments may mention it
            assert '"blocking"' not in code and "'blocking'" not in code, path
            assert "declarativeNetRequest" not in code, path
            assert "webRequestBlocking" not in code, path

    def test_all_urls_is_never_a_required_host_permission(self) -> None:
        data = manifest()
        required = [*data["permissions"], *data["host_permissions"]]
        assert "<all_urls>" not in required
        assert all(
            not re.match(r"^(\*|https?|\*://)\*?://\*/", p) for p in data["host_permissions"]
        )
        assert set(data["host_permissions"]) == {
            "http://localhost:8000/*",
            "http://127.0.0.1:8000/*",
        }

    def test_optional_hosts_are_declared_patterns_not_all_urls(self) -> None:
        for pattern in manifest().get("optional_host_permissions", []):
            assert pattern != "<all_urls>"
            assert pattern in {"http://*/*", "https://*/*"}

    def test_no_static_content_scripts_and_a_strict_csp(self) -> None:
        data = manifest()
        assert "content_scripts" not in data
        csp = data["content_security_policy"]["extension_pages"]
        assert "script-src 'self'" in csp and "object-src 'none'" in csp
        assert "unsafe-inline" not in csp and "unsafe-eval" not in csp

    def test_side_panel_html_has_no_inline_script(self) -> None:
        html = (EXTENSION / "public" / "sidepanel.html").read_text(encoding="utf-8")
        for match in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, flags=re.S | re.I):
            assert 'src="' in match.group(1) and not match.group(2).strip()
        assert not re.search(r"\son[a-z]+\s*=", html, flags=re.I)

    @pytest.mark.parametrize("bad", ["webRequestBlocking", "<all_urls>", "tabs", "cookies"])
    def test_the_check_would_catch_a_bad_manifest(self, bad: str) -> None:
        data = manifest()
        data["permissions"] = [*data["permissions"], bad]
        assert set(data["permissions"]) != EXPECTED_PERMISSIONS
        assert set(data["permissions"]) & FORBIDDEN_PERMISSIONS or bad not in FORBIDDEN_PERMISSIONS

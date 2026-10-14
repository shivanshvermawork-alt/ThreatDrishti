import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

// The same rules are enforced from Python by backend/tests/test_extension_manifest.py, so a manifest
// change fails the build whichever test runner is used.
const extensionRoot = process.cwd(); // `npm test` runs inside the extension folder
const manifestPath = join(extensionRoot, "manifest.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;

const ALLOWED_PERMISSIONS = ["scripting", "sidePanel", "storage", "webRequest"];
const FORBIDDEN_PERMISSIONS = [
  "webRequestBlocking",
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
];

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String) : [];
}

describe("manifest.json", () => {
  it("is Manifest V3 with a service worker and a side panel", () => {
    assert.equal(manifest["manifest_version"], 3);
    assert.deepEqual(manifest["background"], { service_worker: "background.js" });
    assert.deepEqual(manifest["side_panel"], { default_path: "sidepanel.html" });
  });

  it("asks for exactly the permissions it uses, nothing more", () => {
    assert.deepEqual([...strings(manifest["permissions"])].sort(), ALLOWED_PERMISSIONS);
  });

  it("has no blocking, redirecting or otherwise powerful permission", () => {
    const all = [
      ...strings(manifest["permissions"]),
      ...strings(manifest["optional_permissions"]),
      ...strings(manifest["host_permissions"]),
      ...strings(manifest["optional_host_permissions"]),
    ];
    for (const forbidden of FORBIDDEN_PERMISSIONS) {
      assert.ok(!all.includes(forbidden), `forbidden permission: ${forbidden}`);
    }
    assert.ok(!("declarative_net_request" in manifest));
    assert.ok(!("optional_permissions" in manifest) || strings(manifest["optional_permissions"]).length === 0);
  });

  it("never requires <all_urls> or a wildcard host", () => {
    const required = strings(manifest["host_permissions"]);
    assert.deepEqual(required.sort(), ["http://127.0.0.1:8000/*", "http://localhost:8000/*"]);
    for (const pattern of required) {
      assert.notEqual(pattern, "<all_urls>");
      assert.doesNotMatch(pattern, /\*:\/\/|^https?:\/\/\*\//);
    }
  });

  it("declares optional hosts only as http/https patterns (nothing is granted by that)", () => {
    for (const pattern of strings(manifest["optional_host_permissions"])) {
      assert.notEqual(pattern, "<all_urls>");
      assert.match(pattern, /^https?:\/\/\*\/\*$/);
    }
  });

  it("declares no static content scripts (injection is programmatic and in-scope only)", () => {
    assert.ok(!("content_scripts" in manifest));
    assert.ok(!("web_accessible_resources" in manifest));
    assert.ok(!("externally_connectable" in manifest));
  });

  it("has a strict CSP without inline script, eval or remote code", () => {
    const csp = (manifest["content_security_policy"] as { extension_pages?: string }).extension_pages ?? "";
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /object-src 'none'/);
    for (const bad of ["unsafe-inline", "unsafe-eval", "wasm-unsafe-eval", "http://*", "https://*", "*"]) {
      assert.ok(!csp.split(/[\s;]+/).includes(bad), `CSP contains ${bad}`);
    }
    assert.ok(!/script-src[^;]*https?:/.test(csp), "no remote script source");
  });

});

describe("side panel page", () => {
  const html = readFileSync(join(extensionRoot, "public", "sidepanel.html"), "utf8");

  it("has no inline script or inline event handlers (MV3 CSP)", () => {
    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    assert.ok(scripts.length >= 1);
    for (const [, attrs, body] of scripts) {
      assert.match(attrs ?? "", /\bsrc="[^"]+"/, "every script must be external");
      assert.equal((body ?? "").trim(), "", "no inline script body");
    }
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, "no inline event handlers");
    assert.doesNotMatch(html, /javascript:/i);
  });
});

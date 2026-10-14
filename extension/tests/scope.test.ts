import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  MAX_RULES,
  addRule,
  hostOf,
  isHostInScope,
  isUrlInScope,
  normalizeDomainInput,
  originPatternsFor,
  removeRule,
} from "../src/shared/scope";

describe("normalizeDomainInput", () => {
  it("normalises valid input", () => {
    const cases: Array<[string, string]> = [
      ["example.com", "example.com"],
      ["  Example.COM  ", "example.com"],
      ["example.com.", "example.com"],
      ["*.Staging.Example.org", "*.staging.example.org"],
      ["https://Www.Example.com/path?q=1#x", "www.example.com"],
      ["http://t1.staging.example.test:8080/", "t1.staging.example.test"],
      ["localhost", "localhost"],
      ["*.localhost", "*.localhost"],
      ["bücher.example", "xn--bcher-kva.example"],
    ];
    for (const [input, rule] of cases) {
      assert.deepEqual(normalizeDomainInput(input), { ok: true, rule }, input);
    }
  });

  it("rejects empty input", () => {
    for (const input of ["", "   ", "\t\n"]) {
      assert.equal(normalizeDomainInput(input).ok, false, JSON.stringify(input));
    }
  });

  it("rejects a bare wildcard", () => {
    for (const input of ["*", "**", " * "]) assert.equal(normalizeDomainInput(input).ok, false, input);
  });

  it("rejects TLD-only rules", () => {
    for (const input of ["*.com", "com", "*.org", "*.io", "uk", "*.co", "https://com"]) {
      const result = normalizeDomainInput(input);
      assert.equal(result.ok, false, input);
      if (!result.ok) assert.match(result.error, /top-level|Single-label/i);
    }
  });

  it("rejects IP addresses and ranges", () => {
    const inputs = [
      "10.0.0.0/8",
      "10.20.0.0/24",
      "192.168.1.1",
      "1.2.3.4",
      "::1",
      "[::1]",
      "2001:db8::/32",
      "http://10.0.0.5/",
    ];
    for (const input of inputs) assert.equal(normalizeDomainInput(input).ok, false, input);
  });

  it("rejects malformed hosts", () => {
    const inputs = [
      "a b.example.com",
      "-bad.example.com",
      "bad-.example.com",
      "a..b.com",
      "exa$mple.com",
      "user@example.com",
      "example.com:8080",
      "example.com/path",
      "*.",
      "*.*.com",
      "http://user:pw@example.com",
    ];
    for (const input of inputs) assert.equal(normalizeDomainInput(input).ok, false, input);
  });
});

describe("rule lists", () => {
  it("adds, de-duplicates and caps", () => {
    let rules: string[] = [];
    const first = addRule(rules, "Example.com");
    assert.ok(first.ok);
    if (first.ok) rules = first.rules;
    assert.deepEqual(rules, ["example.com"]);
    assert.equal(addRule(rules, "EXAMPLE.com.").ok, false);
    const many = Array.from({ length: MAX_RULES }, (_, i) => `d${i}.example.com`);
    assert.equal(addRule(many, "extra.example.org").ok, false);
  });

  it("removes", () => {
    assert.deepEqual(removeRule(["a.example.com", "b.example.com"], "a.example.com"), [
      "b.example.com",
    ]);
  });
});

describe("scope matching (same rules as backend/app/scope.py)", () => {
  const rules = ["example.com", "*.staging.example.org", "localhost"];

  it("matches whole DNS labels", () => {
    assert.ok(isHostInScope("example.com", rules));
    assert.ok(isHostInScope("a.b.example.com", rules));
    assert.ok(isHostInScope("sub.staging.example.org", rules));
    assert.ok(isHostInScope("localhost", rules));
    assert.equal(isHostInScope("evil-example.com", rules), false);
    assert.equal(isHostInScope("notexample.com", rules), false);
    assert.equal(isHostInScope("example.com.evil.io", rules), false);
    assert.equal(isHostInScope("staging.example.org", rules), false, "wildcard excludes the apex");
    assert.equal(isHostInScope("anything.test", []), false, "empty scope allows nothing");
  });

  it("works on URLs and refuses non-http schemes", () => {
    assert.ok(isUrlInScope("https://www.example.com/a?b=c", rules));
    assert.equal(isUrlInScope("https://evil.test/", rules), false);
    assert.equal(isUrlInScope("chrome-extension://abc/page.html", ["abc"]), false);
    assert.equal(isUrlInScope("not a url", rules), false);
    assert.equal(hostOf("http://EXAMPLE.com./x"), "example.com");
  });
});

describe("host permission patterns", () => {
  it("are per domain and never <all_urls> or a bare wildcard", () => {
    const patterns = originPatternsFor(["example.com", "*.staging.example.org", "localhost"]);
    assert.deepEqual(patterns, [
      "http://*.example.com/*",
      "http://*.staging.example.org/*",
      "http://localhost/*",
      "https://*.example.com/*",
      "https://*.staging.example.org/*",
      "https://localhost/*",
    ]);
    for (const pattern of patterns) {
      assert.notEqual(pattern, "<all_urls>");
      assert.doesNotMatch(pattern, /^\w+:\/\/\*\//);
    }
    assert.deepEqual(originPatternsFor([]), []);
  });
});

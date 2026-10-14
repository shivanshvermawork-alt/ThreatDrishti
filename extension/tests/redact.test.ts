import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  HEADER_ALLOWLIST,
  LIMITS,
  buildHeaders,
  cleanRemoteIp,
  cookieNamesFromHeaders,
  redactUrl,
  redactUrlsInText,
} from "../src/shared/redact";

const SECRET = "s3cr3t-session-value-123";

describe("cookie handling", () => {
  const raw = [
    { name: "Set-Cookie", value: `PHPSESSID=${SECRET}; Path=/; HttpOnly; Secure` },
    { name: "set-cookie", value: `csrftoken=${SECRET}2; SameSite=Lax` },
    { name: "Set-Cookie", value: `PHPSESSID=${SECRET}; Path=/other` },
    { name: "Set-Cookie", value: "no equals sign" },
    { name: "Set-Cookie", value: "bad name with spaces=value" },
    { name: "Set-Cookie", value: "=novalue" },
  ];

  it("keeps cookie names only, de-duplicated", () => {
    assert.deepEqual(cookieNamesFromHeaders(raw), ["PHPSESSID", "csrftoken"]);
  });

  it("never puts a cookie value anywhere in the headers map", () => {
    const headers = buildHeaders(raw);
    assert.deepEqual(headers, {});
    assert.ok(!JSON.stringify(headers).includes(SECRET));
  });

  it("caps the number of names", () => {
    const many = Array.from({ length: 100 }, (_, i) => ({ name: "Set-Cookie", value: `c${i}=v` }));
    assert.equal(cookieNamesFromHeaders(many).length, LIMITS.cookieNames);
  });

  it("drops over-long cookie names", () => {
    const longName = [{ name: "Set-Cookie", value: `${"a".repeat(65)}=1` }];
    assert.deepEqual(cookieNamesFromHeaders(longName), []);
  });
});

describe("header allow-list", () => {
  it("never lets authorization-like or custom headers through", () => {
    const headers = buildHeaders([
      { name: "Authorization", value: "Bearer abc" },
      { name: "Proxy-Authorization", value: "Basic abc" },
      { name: "Cookie", value: `sid=${SECRET}` },
      { name: "Set-Cookie", value: `sid=${SECRET}` },
      { name: "WWW-Authenticate", value: "Bearer realm=x" },
      { name: "X-Auth-Token", value: SECRET },
      { name: "X-Custom-Session", value: SECRET },
      { name: "Server", value: "Apache/2.4.49 (Unix)" },
      { name: "X-Powered-By", value: "PHP/8.1.2" },
    ]);
    assert.deepEqual(headers, { server: "Apache/2.4.49 (Unix)", "x-powered-by": "PHP/8.1.2" });
    assert.ok(!JSON.stringify(headers).includes(SECRET));
  });

  it("lower-cases names, skips value-less headers and joins duplicates", () => {
    const headers = buildHeaders([
      { name: "SERVER", value: "nginx/1.20.0" },
      { name: "Via", value: "1.1 a" },
      { name: "Via", value: "1.1 b" },
      { name: "Content-Type" },
    ]);
    assert.deepEqual(headers, { server: "nginx/1.20.0", via: "1.1 a, 1.1 b" });
  });

  it("strips query strings from URLs inside header values", () => {
    const headers = buildHeaders([
      {
        name: "Link",
        value: '<https://example.com/wp-json/?token=abc123&x=1>; rel="https://api.w.org/"',
      },
    ]);
    assert.ok(!JSON.stringify(headers).includes("token"));
    assert.match(headers["link"] ?? "", /wp-json\//);
    assert.equal(
      redactUrlsInText("see https://user:pw@host.example/p?a=1"),
      "see https://host.example/p",
    );
  });

  it("caps value length and header count and removes control characters", () => {
    const long = buildHeaders([{ name: "Server", value: "x".repeat(2000) }]);
    assert.equal(long["server"]?.length, LIMITS.headerValue);
    assert.equal(buildHeaders([{ name: "Server", value: "a\u0000b\u0007c" }])["server"], "abc");
    assert.ok(HEADER_ALLOWLIST.size <= LIMITS.headers);
  });
});

describe("URL redaction", () => {
  it("removes credentials, fragments and token-like query parameters", () => {
    assert.equal(
      redactUrl("https://user:pw@cdn.example.com/app.js?token=abcDEF123&session=zzz#frag"),
      "https://cdn.example.com/app.js",
    );
    assert.equal(
      redactUrl("https://x.example.com/?access_token=1&api_key=2"),
      "https://x.example.com/",
    );
  });

  it("keeps version-looking ver/v/version parameters only", () => {
    assert.equal(
      redactUrl("https://x.example.com/jquery.js?ver=3.4.1&sid=abcdef"),
      "https://x.example.com/jquery.js?ver=3.4.1",
    );
    assert.equal(
      redactUrl("https://x.example.com/a.js?v=1.2.3-rc1"),
      "https://x.example.com/a.js?v=1.2.3-rc1",
    );
    // a "ver" that is really a token is dropped
    assert.equal(
      redactUrl("https://x.example.com/a.js?ver=eyJhbGciOiJIUzI1NiJ9.payload.sig"),
      "https://x.example.com/a.js",
    );
    assert.equal(
      redactUrl("https://x.example.com/a.js?version=abcdefghijklmnop"),
      "https://x.example.com/a.js",
    );
  });

  it("refuses everything that is not http(s)", () => {
    const bad = ["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "chrome://x"];
    for (const value of [...bad, "not a url", ""]) assert.equal(redactUrl(value), null, value);
  });

  it("caps the length", () => {
    const out = redactUrl(`https://x.example.com/${"a".repeat(1000)}`);
    assert.ok(out !== null && out.length <= LIMITS.scriptUrl);
  });
});

describe("remote ip", () => {
  it("accepts IP literals only", () => {
    assert.equal(cleanRemoteIp("10.20.0.11"), "10.20.0.11");
    assert.equal(cleanRemoteIp("2001:db8::1"), "2001:db8::1");
    assert.equal(cleanRemoteIp("999.1.1.1"), undefined);
    assert.equal(cleanRemoteIp("example.com"), undefined);
    assert.equal(cleanRemoteIp("<script>"), undefined);
    assert.equal(cleanRemoteIp(undefined), undefined);
  });
});

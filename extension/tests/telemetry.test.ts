import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

import { buildMarkers } from "../src/shared/markers";
import { LIMITS } from "../src/shared/redact";
import {
  TELEMETRY_KEYS,
  buildTelemetry,
  isValidTelemetry,
  type PageRecord,
} from "../src/shared/telemetry";

// `npm test` runs with the extension folder as the working directory.
const extensionRoot = process.cwd();
const fixturesDir = join(extensionRoot, "..", "evaluation", "fixtures");
const goldenPath = join(extensionRoot, "tests", "golden", "telemetry-sample.json");
const NOW = new Date("2026-10-14T09:30:00.000Z");

const COOKIE_VALUE = "c00kie-v4lue-9f8e7d";
const QUERY_TOKEN = "tok-ABCDEF123456";

function record(overrides: Partial<PageRecord> = {}): PageRecord {
  return {
    tabId: 7,
    url: `https://www.example.com/index.php?session=${QUERY_TOKEN}#section`,
    statusCode: 200,
    remoteIp: "93.184.216.34",
    rawHeaders: [
      { name: "Server", value: "Apache/2.4.49 (Unix)" },
      { name: "X-Powered-By", value: "PHP/8.1.2" },
      { name: "Content-Type", value: "text/html; charset=UTF-8" },
      { name: "Set-Cookie", value: `PHPSESSID=${COOKIE_VALUE}; path=/; HttpOnly` },
      { name: "Authorization", value: "Bearer should-never-appear" },
      { name: "X-Session-Token", value: QUERY_TOKEN },
    ],
    scriptUrls: [
      `https://code.jquery.com/jquery-3.4.1.min.js?token=${QUERY_TOKEN}`,
      "https://www.example.com/wp-includes/js/wp-embed.min.js?ver=6.4.2&sid=xyz",
      "https://code.jquery.com/jquery-3.4.1.min.js",
      "javascript:alert(1)",
    ],
    domMarkers: ["title=Example", "meta[generator]=WordPress 6.4.2", "global:jQuery.fn.jquery=3.4.1"],
    startedAt: NOW.getTime(),
    ...overrides,
  };
}

describe("buildTelemetry", () => {
  it("produces exactly the documented fields", () => {
    const t = buildTelemetry(record(), NOW);
    assert.ok(t);
    assert.deepEqual(Object.keys(t).sort(), [...TELEMETRY_KEYS].sort());
    assert.equal(t.url, "https://www.example.com/index.php");
    assert.equal(t.status_code, 200);
    assert.equal(t.remote_ip, "93.184.216.34");
    assert.equal(t.captured_at, "2026-10-14T09:30:00.000Z");
    assert.deepEqual(t.headers, {
      server: "Apache/2.4.49 (Unix)",
      "x-powered-by": "PHP/8.1.2",
      "content-type": "text/html; charset=UTF-8",
    });
    assert.deepEqual(t.cookie_names, ["PHPSESSID"]);
    assert.deepEqual(t.script_urls, [
      "https://code.jquery.com/jquery-3.4.1.min.js",
      "https://www.example.com/wp-includes/js/wp-embed.min.js?ver=6.4.2",
    ]);
    assert.ok(isValidTelemetry(t));
  });

  it("never lets a cookie value, token or Authorization value leave the browser", () => {
    const wire = JSON.stringify(buildTelemetry(record(), NOW));
    for (const secret of [COOKIE_VALUE, QUERY_TOKEN, "should-never-appear", "Bearer", "#section"]) {
      assert.ok(!wire.includes(secret), `leaked: ${secret}`);
    }
  });

  it("omits fields it does not have instead of sending nulls", () => {
    const t = buildTelemetry(record({ statusCode: undefined, remoteIp: undefined }), NOW);
    assert.ok(t);
    assert.ok(!("status_code" in t) && !("remote_ip" in t));
    assert.ok(isValidTelemetry(t));
  });

  it("rejects pages that are not http(s)", () => {
    assert.equal(buildTelemetry(record({ url: "chrome://settings" }), NOW), null);
    assert.equal(buildTelemetry(record({ url: "about:blank" }), NOW), null);
  });

  it("caps counts and sizes", () => {
    const t = buildTelemetry(
      record({
        scriptUrls: Array.from({ length: 500 }, (_, i) => `https://cdn.example.com/s${i}.js`),
        domMarkers: Array.from({ length: 500 }, (_, i) => `title=${"x".repeat(1000)}${i}`),
        rawHeaders: Array.from({ length: 500 }, (_, i) => ({ name: "Set-Cookie", value: `c${i}=v` })),
      }),
      NOW,
    );
    assert.ok(t);
    assert.ok(t.script_urls.length <= LIMITS.scriptUrls);
    assert.ok(t.dom_markers.length <= LIMITS.domMarkers);
    assert.ok(t.dom_markers.every((m) => m.length <= LIMITS.domMarker));
    assert.ok(t.cookie_names.length <= LIMITS.cookieNames);
  });

  it("fits comfortably inside the backend frame limit", () => {
    const t = buildTelemetry(
      record({
        scriptUrls: Array.from({ length: 500 }, (_, i) => `https://cdn.example.com/${"p".repeat(300)}${i}.js`),
        domMarkers: Array.from({ length: 500 }, (_, i) => `h3=${"y".repeat(300)}${i}`),
      }),
      NOW,
    );
    assert.ok(JSON.stringify(t).length < 128 * 1024);
  });
});

describe("telemetry format matches the evaluation fixtures", () => {
  const targets = readdirSync(fixturesDir).filter((name) => /^T\d+$/.test(name));

  it("finds the five benchmark fixtures", () => {
    assert.equal(targets.length, 5);
  });

  for (const target of targets) {
    it(`${target}: the fixture payload is valid extension telemetry`, () => {
      const fixture = JSON.parse(readFileSync(join(fixturesDir, target, "telemetry.json"), "utf8"));
      assert.ok(isValidTelemetry(fixture.payload), `${target} payload shape`);
      for (const key of Object.keys(fixture.payload)) {
        assert.ok((TELEMETRY_KEYS as readonly string[]).includes(key), `${target}: unknown key ${key}`);
      }
    });

    it(`${target}: rebuilding the fixture through the builder keeps the evidence`, () => {
      const payload = JSON.parse(readFileSync(join(fixturesDir, target, "telemetry.json"), "utf8")).payload;
      const rebuilt = buildTelemetry(
        {
          tabId: 1,
          url: payload.url,
          statusCode: payload.status_code,
          remoteIp: payload.remote_ip,
          rawHeaders: Object.entries(payload.headers as Record<string, string>).map(([name, value]) => ({
            name,
            value,
          })),
          scriptUrls: payload.script_urls,
          domMarkers: payload.dom_markers,
          startedAt: 0,
        },
        NOW,
      );
      assert.ok(rebuilt);
      assert.equal(rebuilt.url, payload.url);
      assert.equal(rebuilt.remote_ip, payload.remote_ip);
      assert.deepEqual(rebuilt.script_urls, payload.script_urls);
      assert.deepEqual(rebuilt.dom_markers, payload.dom_markers);
      // the fixture's server/x-powered-by style headers survive the allow-list
      for (const name of ["server", "x-powered-by", "content-type"]) {
        if (name in payload.headers) assert.equal(rebuilt.headers[name], payload.headers[name]);
      }
    });
  }

  it("DOM markers use the same notation as the fixtures", () => {
    const markers = buildMarkers(
      {
        title: "HTTP Status 404 - Not Found",
        metaGenerators: ["WordPress 6.4.2"],
        ngVersion: "17.0.2",
        footers: ["Apache Tomcat/9.0.30"],
        headings: [],
      },
      { "jQuery.fn.jquery": "3.4.1", "bootstrap.Tooltip.VERSION": "3.3.7" },
    );
    assert.deepEqual(markers, [
      "title=HTTP Status 404 - Not Found",
      "meta[generator]=WordPress 6.4.2",
      "attr:ng-version=17.0.2",
      "footer=Apache Tomcat/9.0.30",
      "global:jQuery.fn.jquery=3.4.1",
      "global:bootstrap.Tooltip.VERSION=3.3.7",
    ]);
    const t3 = JSON.parse(readFileSync(join(fixturesDir, "T3", "telemetry.json"), "utf8")).payload;
    assert.ok(t3.dom_markers.includes("footer=Apache Tomcat/9.0.30"));
  });
});

describe("golden sample (also validated by the backend, see backend/tests/test_extension_contract.py)", () => {
  const sample = buildTelemetry(
    {
      tabId: 1,
      url: "http://t1.staging.example.test:8080/index.html?sid=secret#top",
      statusCode: 200,
      remoteIp: "10.20.0.11",
      rawHeaders: [
        { name: "Server", value: "Apache/2.4.49 (Unix)" },
        { name: "Content-Type", value: "text/html; charset=UTF-8" },
        { name: "Set-Cookie", value: "JSESSIONID=do-not-send; Path=/; HttpOnly" },
      ],
      scriptUrls: ["https://code.jquery.com/jquery-3.4.1.min.js?token=zzz"],
      domMarkers: buildMarkers(
        { title: "It works!", metaGenerators: [], ngVersion: null, footers: [], headings: [] },
        { "jQuery.fn.jquery": "3.4.1" },
      ),
      startedAt: 0,
    },
    NOW,
  );

  it("is what the builder produces", () => {
    if (process.env["UPDATE_GOLDEN"] === "1" || !existsSync(goldenPath)) {
      writeFileSync(goldenPath, JSON.stringify(sample, null, 2) + "\n");
    }
    assert.deepEqual(JSON.parse(readFileSync(goldenPath, "utf8")), sample);
  });
});

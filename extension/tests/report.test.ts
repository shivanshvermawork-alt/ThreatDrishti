import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { ReviewCardPayload } from "../src/shared/protocol";
import {
  buildReport,
  categoryFor,
  compareDotted,
  detectedFromStream,
  flawText,
  safeFrom,
  shortName,
  summaryText,
  urgencyOf,
} from "../src/sidepanel/report";
import { cardsForSite, checkedAtText, scanSteps, screenFor, tamperTile, type ScreenInput } from "../src/sidepanel/screens";
import { applyEnvelope, initialState, pushItem, type AppState } from "../src/sidepanel/store";
import type { Envelope } from "../src/shared/protocol";

function card(over: Partial<ReviewCardPayload> = {}): ReviewCardPayload {
  return {
    finding_id: over.finding_id ?? `f-${Math.random()}`,
    title: "t",
    severity: "medium",
    cve_id: "CVE-2021-0001",
    cvss_v3_score: 5.0,
    confidence: 0.9,
    confidence_breakdown: {},
    evidence: [],
    description: "A flaw lets someone read files. More text here.\n\nWhy this was flagged: range match.",
    technology: "Apache HTTP Server",
    version: "2.4.49",
    below_threshold: false,
    status: "pending",
    matched_rule: null,
    nvd_data_as_of: null,
    target_url: null,
    fixed_in: { status: "fixed_in", version: "2.4.51", text: "fixed in: 2.4.51 or later" },
    ...over,
  };
}

const kev = { kev: { status: "listed" as const, text: "listed" }, epss: { status: "no_data" as const, text: "none" } };
const epss = (p: number) => ({ kev: { status: "not_listed" as const, text: "no" }, epss: { status: "scored" as const, text: "s", percentile: p } });

describe("urgencyOf", () => {
  it("KEV listing is always 'now', whatever the severity", () => {
    assert.equal(urgencyOf(card({ severity: "low", risk: kev })), "now");
  });
  it("critical and high are 'soon'; so is an EPSS percentile of 0.9 or more", () => {
    assert.equal(urgencyOf(card({ severity: "critical" })), "soon");
    assert.equal(urgencyOf(card({ severity: "high" })), "soon");
    assert.equal(urgencyOf(card({ severity: "medium", risk: epss(0.9) })), "soon");
    assert.equal(urgencyOf(card({ severity: "medium", risk: epss(0.89) })), "low");
  });
  it("missing risk data does not lower a high-severity flaw", () => {
    assert.equal(urgencyOf(card({ severity: "high", risk: undefined })), "soon");
  });
  it("everything else is low", () => {
    assert.equal(urgencyOf(card({ severity: "unknown" })), "low");
  });
});

describe("versions", () => {
  it("compares dotted numbers numerically, not as text", () => {
    assert.equal(compareDotted("2.4.9", "2.4.51"), -1);
    assert.equal(compareDotted("2.4.51", "2.4.51"), 0);
    assert.equal(compareDotted("3.10", "3.9"), 1);
    assert.equal(compareDotted("1.2", "1.2.0"), 0);
  });
  it("returns null for versions that are not numeric", () => {
    assert.equal(compareDotted("latest", "1.0"), null);
  });
  it("safeFrom takes the highest fixed version across flaws", () => {
    const s = safeFrom([
      card({ fixed_in: { status: "fixed_in", version: "2.4.51", text: "" } }),
      card({ fixed_in: { status: "fixed_in", version: "2.4.9", text: "" } }),
    ]);
    assert.equal(s.version, "2.4.51");
    assert.equal(s.covered, 2);
  });
  it("safeFrom does not claim a version when a flaw states no fix", () => {
    const s = safeFrom([
      card({ fixed_in: { status: "fixed_in", version: "2.4.51", text: "" } }),
      card({ fixed_in: { status: "no_fix_stated", version: "2.4.50", text: "" } }),
    ]);
    assert.equal(s.version, "2.4.51");
    assert.equal(s.covered, 1);
    assert.equal(s.total, 2);
  });
  it("safeFrom gives no version when versions can't be compared", () => {
    const s = safeFrom([
      card({ fixed_in: { status: "fixed_in", version: "2.4.51", text: "" } }),
      card({ fixed_in: { status: "fixed_in", version: "release-x", text: "" } }),
    ]);
    assert.equal(s.version, null);
  });
});

describe("names", () => {
  it("shortens only known trailing words", () => {
    assert.equal(shortName("Apache HTTP Server"), "Apache");
    assert.equal(shortName("jQuery"), "jQuery");
  });
  it("category is a plain label with a safe fallback", () => {
    assert.equal(categoryFor("nginx"), "Web server");
    assert.equal(categoryFor("Bootstrap"), "Page styles");
    assert.equal(categoryFor("Totally Unknown Thing"), "Software");
    assert.equal(categoryFor("Foo", "web-server"), "Web server");
  });
});

describe("buildReport", () => {
  const cards = [
    card({ finding_id: "a1", cve_id: "CVE-2021-41773", severity: "high", cvss_v3_score: 7.5, risk: kev }),
    card({ finding_id: "a2", cve_id: "CVE-2021-42013", severity: "critical", cvss_v3_score: 9.8, risk: kev }),
    card({ finding_id: "a3", cve_id: "CVE-2021-41524", severity: "high", cvss_v3_score: 7.5 }),
    card({ finding_id: "j1", technology: "jQuery", version: "3.4.1", severity: "medium", fixed_in: { status: "fixed_in", version: "3.5.0", text: "" } }),
  ];

  it("groups by program and counts urgency", () => {
    const r = buildReport(cards);
    assert.equal(r.programs.length, 2);
    const apache = r.programs[0]!;
    assert.equal(apache.name, "Apache");
    assert.equal(apache.flaws, 3);
    assert.equal(apache.now, 2);
    assert.equal(apache.soon, 1);
    assert.equal(apache.verdict, "update_now");
    assert.equal(apache.safeFrom.version, "2.4.51");
    assert.equal(r.now, 2);
    assert.equal(r.flaws, 4);
  });

  it("orders flaws: used in attacks first, then by severity score", () => {
    const apache = buildReport(cards).programs[0]!;
    assert.deepEqual(apache.cards.map((c) => c.finding_id), ["a2", "a1", "a3"]);
  });

  it("jQuery with a medium flaw needs an update but not an urgent one", () => {
    const j = buildReport(cards).programs[1]!;
    assert.equal(j.verdict, "update");
    assert.equal(j.low, 1);
  });

  it("headline counts programs that need updating, and names the first", () => {
    const r = buildReport(cards, [{ name: "nginx", version: null }]);
    assert.equal(r.total, 3);
    assert.equal(r.needUpdate, 2);
    assert.equal(r.headline, "2 of 3 programs need updating");
    assert.match(r.lede, /2 flaws are being used in real attacks right now\. Start with Apache\./);
  });

  it("a program with a hidden version has nothing to check and needs no action", () => {
    const r = buildReport(cards, [{ name: "nginx", version: null }]);
    const nginx = r.programs.find((p) => p.name === "nginx")!;
    assert.equal(nginx.verdict, "no_action");
    assert.match(nginx.note, /version not shown/);
  });

  it("a detected program with a version and no flaws is not called safe", () => {
    const r = buildReport([], [{ name: "Caddy", version: "2.7.0" }]);
    assert.match(r.programs[0]!.note, /no known flaws matched this version/);
    assert.match(r.lede, /not a guarantee/);
  });

  it("rejected ('Not relevant') flaws are left out; undecided ones stay", () => {
    const r = buildReport([card({ finding_id: "x", status: "rejected" }), card({ finding_id: "y", status: "approved" }), card({ finding_id: "z" })]);
    assert.equal(r.flaws, 2);
  });

  it("does not list a detected program twice when it already has findings", () => {
    const r = buildReport(cards, [{ name: "Apache HTTP Server", version: "2.4.49" }]);
    assert.equal(r.programs.filter((p) => p.name === "Apache").length, 1);
  });

  it("an empty report says so without claiming anything is fine", () => {
    const r = buildReport([]);
    assert.equal(r.headline, "Nothing to report yet");
  });

  it("'mostly low risk' needs at least 4 flaws and 75% low", () => {
    const many = Array.from({ length: 8 }, (_, i) => card({ finding_id: `b${i}`, technology: "Bootstrap", version: "3.3.7", severity: i === 0 ? "high" : "low" }));
    assert.match(buildReport(many).programs[0]!.note, /mostly low risk/);
    const few = many.slice(0, 2).map((c) => ({ ...c, severity: "low" }));
    assert.doesNotMatch(buildReport(few).programs[0]!.note, /mostly/);
  });
});

describe("flawText", () => {
  it("uses the NVD's first sentence and never rewrites it", () => {
    const f = flawText(card({ cve_id: "CVE-2021-41773" }));
    assert.equal(f.title, "A flaw lets someone read files.");
    assert.equal(f.cve, "CVE-2021-41773");
    assert.equal(f.severityText, "Severity 5.0 of 10");
  });
  it("handles a missing score and a malformed CVE id", () => {
    const f = flawText(card({ cvss_v3_score: null, cve_id: "not-a-cve" }));
    assert.equal(f.cve, null);
    assert.equal(f.severityText, "Severity not scored");
  });
});

describe("detectedFromStream", () => {
  it("reads the latest fingerprint result and keeps only strings", () => {
    let s = initialState();
    s = pushItem(s, { kind: "tool_result", title: "fingerprint_technologies", status: "ok", detail: { technologies: [{ name: "Apache HTTP Server", version: "2.4.49", category: "web-server" }, { name: 5 }, null, { name: "nginx" }] } });
    const d = detectedFromStream(s.stream);
    assert.deepEqual(d.map((x) => [x.name, x.version]), [["Apache HTTP Server", "2.4.49"], ["nginx", null]]);
  });
  it("ignores failed results and returns nothing when there is none", () => {
    let s = initialState();
    s = pushItem(s, { kind: "tool_result", title: "fingerprint_technologies", status: "error", detail: { technologies: [{ name: "x" }] } });
    assert.deepEqual(detectedFromStream(s.stream), []);
  });
});

describe("summaryText", () => {
  it("states unreviewed flaws and does not say 'safe'", () => {
    const r = buildReport([card({ finding_id: "a" })]);
    const t = summaryText("mystore.example", r, new Date("2026-12-22T10:30:00Z"), 1);
    assert.match(t, /mystore\.example/);
    assert.match(t, /2026-12-22 10:30 UTC/);
    assert.match(t, /1 flaw not yet reviewed by a person/);
    assert.doesNotMatch(t, /\bsafe\b(?! from)/i);
  });
});

// ---------------------------------------------------------------------- screens

const base: ScreenInput = { paired: true, scopeCount: 1, running: false, hasFindings: false, skippedAdd: false, override: null };

describe("screenFor", () => {
  it("unpaired goes to Connect, then Add site, then Scanning, then Report", () => {
    assert.equal(screenFor({ ...base, paired: false }), "connect");
    assert.equal(screenFor({ ...base, scopeCount: 0 }), "add");
    assert.equal(screenFor({ ...base, running: true }), "scanning");
    assert.equal(screenFor(base), "report");
  });
  it("'Not now' on Add site lands on the report", () => {
    assert.equal(screenFor({ ...base, scopeCount: 0, skippedAdd: true }), "report");
  });
  it("Settings opens from anywhere, including before pairing", () => {
    assert.equal(screenFor({ ...base, paired: false, override: "settings" }), "settings");
    assert.equal(screenFor({ ...base, running: true, override: "settings" }), "settings");
  });
  it("a program page needs findings to show", () => {
    assert.equal(screenFor({ ...base, override: "issue", hasFindings: true }), "issue");
    assert.equal(screenFor({ ...base, override: "issue", hasFindings: false }), "report");
  });
});

function env(type: Envelope["type"], payload: Record<string, unknown>): Envelope {
  return { type, session_id: "s", seq: 1, timestamp: "2026-12-22T10:00:00.000Z", payload };
}

describe("scanSteps", () => {
  it("starts with the first step waiting for the page", () => {
    const steps = scanSteps(initialState());
    assert.deepEqual(steps.map((s) => s.status), ["active", "todo", "todo", "todo"]);
    assert.match(steps[0]!.detail, /Reload the site's tab/);
  });
  it("moves along as results arrive and lists what was found", () => {
    let s: AppState = pushItem(initialState(), { kind: "telemetry", title: "Page captured" });
    s = applyEnvelope(s, env("agent_status", { state: "started", url: "https://mystore.example/" }));
    s = applyEnvelope(s, env("tool_result", { call_id: "1", tool: "fingerprint_technologies", status: "ok", result: { technologies: [{ name: "jQuery", version: "3.4.1" }, { name: "nginx" }] } }));
    const steps = scanSteps(s);
    assert.deepEqual(steps.map((x) => x.status), ["done", "done", "active", "todo"]);
    assert.match(steps[1]!.detail, /jQuery 3\.4\.1, nginx \(version hidden\)/);
  });
  it("everything is done once the run has finished", () => {
    let s: AppState = applyEnvelope(initialState(), env("agent_status", { state: "started", url: "https://a.example/" }));
    s = applyEnvelope(s, env("agent_status", { state: "finished", status: "completed", stop_reason: "converged", findings: 0 }));
    assert.deepEqual(scanSteps(s).map((x) => x.status), ["done", "done", "done", "done"]);
  });
  it("a step is never done while an earlier one is not", () => {
    const s = applyEnvelope(initialState(), env("tool_result", { call_id: "1", tool: "nvd_cve_search", status: "ok", result: {} }));
    const steps = scanSteps(s);
    const firstOpen = steps.findIndex((x) => x.status !== "done");
    assert.ok(steps.slice(firstOpen).every((x) => x.status !== "done"));
  });
});

describe("tamperTile", () => {
  it("shows nothing when the backend did not report a count", () => {
    assert.equal(tamperTile(null, false), null);
  });
  it("zero flags: passed, and never claims the page was clean", () => {
    const t = tamperTile(0, false)!;
    assert.equal(t.tone, "good");
    assert.match(t.text, /detected/);
    assert.doesNotMatch(t.text, /\bclean\b|\bno attack/i);
  });
  it("some flags: warns, says the text was not obeyed as a command, and names the safeguards", () => {
    const t = tamperTile(2, false)!;
    assert.equal(t.tone, "warn");
    assert.match(t.title, /2 hidden instructions/);
    assert.match(t.text, /not as commands/);
    assert.match(t.text, /read-only/);
    assert.match(tamperTile(1, false)!.title, /^1 hidden instruction /);
  });
  it("an incomplete run overrides a passing tile", () => {
    assert.equal(tamperTile(0, true)!.tone, "bad");
  });
  it("says so when the output guard removed text, even if no hidden instruction was found", () => {
    const t = tamperTile(0, false, 2)!;
    assert.equal(t.tone, "warn");
    assert.match(t.text, /2 sentences in the AI's notes/);
    assert.doesNotMatch(t.title, /passed/);
    assert.match(tamperTile(3, false, 1)!.text, /1 sentence in the AI's notes/);
    assert.equal(tamperTile(0, false, 0)!.tone, "good");
  });
});

describe("store keeps the injection count from the finished message", () => {
  it("records a number, ignores junk, and resets on a new run", () => {
    let s = applyEnvelope(initialState(), env("agent_status", { state: "started" }));
    s = applyEnvelope(s, env("agent_status", { state: "finished", injection_flags: 2 }));
    assert.equal(s.run.injectionFlags, 2);
    assert.equal(s.run.finishedAt, "2026-12-22T10:00:00.000Z");
    s = applyEnvelope(s, env("agent_status", { state: "started" }));
    assert.equal(s.run.injectionFlags, null);
    s = applyEnvelope(s, env("agent_status", { state: "finished", injection_flags: "lots" }));
    assert.equal(s.run.injectionFlags, null);
    s = applyEnvelope(s, env("agent_status", { state: "finished", injection_flags: -3 }));
    assert.equal(s.run.injectionFlags, null);
  });
});

describe("checkedAtText", () => {
  it("says today for the same day", () => {
    const now = new Date(2026, 11, 22, 12, 0);
    assert.equal(checkedAtText(new Date(2026, 11, 22, 0, 44), now), "Checked today at 00:44");
    assert.equal(checkedAtText(null, now), "Not checked yet");
  });
});

describe("one report per site", () => {
  const dvwa = card({ finding_id: "a", target_url: "http://dvwa.localhost:19001/login.php" });
  const crex = card({ finding_id: "b", target_url: "https://crex.com/" });
  const unknown = card({ finding_id: "c", target_url: null });

  it("drops saved findings that belong to other sites", () => {
    const kept = cardsForSite([dvwa, crex, unknown], "crex.com");
    assert.deepEqual(kept.map((c) => c.finding_id), ["b", "c"]);
  });

  it("matches the port too, so two local apps stay apart", () => {
    assert.deepEqual(cardsForSite([dvwa, crex], "dvwa.localhost:19001").map((c) => c.finding_id), ["a"]);
    assert.deepEqual(cardsForSite([dvwa, crex], "dvwa.localhost:8080").map((c) => c.finding_id), []);
  });

  it("uses the newest saved site until a live target is known", () => {
    const older = card({ finding_id: "o", target_url: "http://dvwa.localhost:19001/", created_at: "2026-12-22T10:00:00Z" });
    const newer = card({ finding_id: "n", target_url: "https://crex.com/", created_at: "2026-12-22T16:00:00Z" });
    assert.deepEqual(cardsForSite([older, newer], null).map((c) => c.finding_id), ["n"]);
  });

  it("keeps everything when no card has a usable address or time", () => {
    assert.equal(cardsForSite([unknown], null).length, 1);
  });
});

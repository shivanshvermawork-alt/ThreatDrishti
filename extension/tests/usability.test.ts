import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

import type { ReviewCardPayload } from "../src/shared/protocol";
import {
  SEVERITY_ICON,
  badgeFor,
  safetyItems,
  shortcutAction,
  stepFocus,
  summaryStrip,
  type KeyInfo,
} from "../src/sidepanel/chrome-ui";
import { plainSummary } from "../src/sidepanel/plain";
import {
  errorKindForPairing,
  friendlyError,
  normalizeCode,
  wizardState,
  type WizardInput,
} from "../src/sidepanel/wizard";

const root = process.cwd();

function card(over: Partial<ReviewCardPayload> = {}): ReviewCardPayload {
  return {
    finding_id: "f1",
    title: "t",
    severity: "critical",
    cve_id: "CVE-2021-41773",
    cvss_v3_score: 9.8,
    confidence: 0.9,
    confidence_breakdown: {},
    evidence: [],
    description:
      "A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files.\n\nWhy this was flagged: range match. A match means the observed version lies in an affected range.\n\nExplanation: Apache 2.4.49 was observed and NVD lists this version inside an affected range.",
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

const blank: WizardInput = { paired: false, connected: false, scopeCount: 0, pageSeen: false, cardCount: 0, decidedCount: 0, dismissed: false };

describe("setup wizard state", () => {
  it("starts at Connect and moves one step at a time", () => {
    assert.equal(wizardState(blank).current, "connect");
    assert.equal(wizardState({ ...blank, paired: true, connected: true }).current, "scope");
    assert.equal(wizardState({ ...blank, paired: true, connected: true, scopeCount: 1 }).current, "open");
    assert.equal(wizardState({ ...blank, paired: true, connected: true, scopeCount: 1, pageSeen: true }).current, "review");
  });

  it("a later step is never done while an earlier one is open", () => {
    const state = wizardState({ ...blank, scopeCount: 2, pageSeen: true, cardCount: 3, decidedCount: 1 });
    assert.deepEqual(state.steps.map((s) => s.status), ["current", "todo", "todo", "todo"]);
    assert.equal(state.complete, false);
  });

  it("finishes after the first decision and then hides itself", () => {
    const all: WizardInput = { ...blank, paired: true, connected: true, scopeCount: 1, pageSeen: true, cardCount: 2, decidedCount: 1 };
    const done = wizardState(all);
    assert.ok(done.complete && done.current === null && done.doneCount === 4 && !done.visible);
    assert.equal(wizardState({ ...all, decidedCount: 0 }).visible, true);
  });

  it("can be dismissed, but dismissing never completes a step", () => {
    const state = wizardState({ ...blank, dismissed: true });
    assert.equal(state.visible, false);
    assert.equal(state.doneCount, 0);
  });

  it("has a title and a hint for every step", () => {
    for (const step of wizardState(blank).steps) assert.ok(step.title && step.hint.length > 20);
  });
});

describe("friendly errors and pairing codes", () => {
  it("speaks plainly about the problems of the first minute", () => {
    assert.match(friendlyError("backend_down"), /backend isn't running.*start\.ps1/i);
    assert.match(friendlyError("expired_code"), /expired/);
    assert.match(friendlyError("locked"), /locked/);
    assert.match(friendlyError("scope_refused", "TLD-only"), /TLD-only/);
    for (const kind of ["backend_down", "not_paired", "wrong_code", "expired_code", "used_code", "locked", "rate_limited", "permission_denied", "unknown"] as const) {
      assert.doesNotMatch(friendlyError(kind), /exception|traceback|undefined|\[object/i);
    }
  });

  it("maps the backend's reasons", () => {
    assert.equal(errorKindForPairing(0, undefined), "backend_down");
    assert.equal(errorKindForPairing(401, "wrong"), "wrong_code");
    assert.equal(errorKindForPairing(401, "expired"), "expired_code");
    assert.equal(errorKindForPairing(401, "used"), "used_code");
    assert.equal(errorKindForPairing(429, "locked"), "locked");
    assert.equal(errorKindForPairing(429, "rate_limited"), "rate_limited");
    assert.equal(errorKindForPairing(500, "???"), "unknown");
  });

  it("accepts the code in friendly forms and refuses look-alike characters", () => {
    assert.equal(normalizeCode("abcd-2345"), "ABCD2345");
    assert.equal(normalizeCode(" ABCD 2345 "), "ABCD2345");
    assert.equal(normalizeCode("ABCD-234"), null);
    assert.equal(normalizeCode("ABCD-23O5"), null); // O is not in the alphabet
    assert.equal(normalizeCode("ABCD-2341"), null); // neither is 1
    assert.equal(normalizeCode(""), null);
  });
});

describe("simple view is built from the stored fields", () => {
  it("states the product, the flaw, the fix and a distribution caveat", () => {
    const s = plainSummary(card());
    assert.match(s.headline, /^Apache HTTP Server 2\.4\.49 has a known critical-severity flaw CVE-2021-41773 \(CVSS 9\.8\)\.$/);
    assert.match(s.what, /^A flaw was found in a change made to path normalization in Apache HTTP Server 2\.4\.49\.$/);
    assert.equal(s.fix, "Upgrade to 2.4.51 or later.");
    assert.match(s.caveat, /distributor may already have patched/);
  });

  it("the fix line follows the derived guidance and never guesses", () => {
    assert.match(plainSummary(card({ fixed_in: { status: "no_fix_stated", version: "2.4.50", text: "x" } })).fix, /NVD names no fixed version.*newer than 2\.4\.50/);
    assert.match(plainSummary(card({ fixed_in: { status: "unknown", version: null, text: "unknown" } })).fix, /No fix is stated in NVD/);
    assert.match(plainSummary(card({ fixed_in: undefined })).fix, /No fix is stated in NVD/);
  });

  it("uses the model's explanation only when it says more than the default sentence", () => {
    assert.equal(plainSummary(card()).explanation, null);
    const own = card({ description: "NVD text.\n\nWhy this was flagged: x.\n\nExplanation: This server's old Apache lets visitors read files outside the web folder." });
    assert.match(plainSummary(own).explanation ?? "", /read files outside the web folder/);
  });

  it("flags active exploitation from KEV and keeps risk wording honest", () => {
    const kev = card({ risk: { kev: { status: "listed", text: "in the CISA KEV catalog (added 2021-11-03)" }, epss: { status: "no_data", text: "no EPSS data" } } });
    assert.match(plainSummary(kev).risk ?? "", /Actively exploited \(CISA KEV\)/);
    assert.equal(plainSummary(card()).risk, null);
  });

  it("the verdict, score and fix do not depend on the model text", () => {
    const withText = plainSummary(card());
    const without = plainSummary(card({ description: "A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49." }));
    assert.equal(withText.headline, without.headline);
    assert.equal(withText.fix, without.fix);
  });

  it("copes with empty descriptions", () => {
    const s = plainSummary(card({ description: "", technology: null, version: null, cve_id: null, cvss_v3_score: null, severity: "weird" }));
    assert.match(s.headline, /^This software has a known flaw\.$/);
    assert.match(s.what, /no description/);
  });
});

describe("toolbar badge", () => {
  it("shows the pending count, nothing at zero, and caps large numbers", () => {
    assert.equal(badgeFor(0, false).text, "");
    assert.equal(badgeFor(7, false).text, "7");
    assert.equal(badgeFor(150, false).text, "99+");
    assert.match(badgeFor(1, false).title, /1 finding waiting/);
    assert.match(badgeFor(2, false).title, /2 findings waiting/);
  });

  it("HALTED is distinct in text, colour and title, whatever is pending", () => {
    const halted = badgeFor(12, true);
    const normal = badgeFor(12, false);
    assert.equal(halted.text, "OFF");
    assert.notEqual(halted.color, normal.color);
    assert.match(halted.title, /HALTED/);
  });
});

describe("summary strip", () => {
  it("counts by severity with an icon and a word, plus the kill-switch state", () => {
    const cards = [card({ severity: "critical" }), card({ severity: "critical" }), card({ severity: "low" }), card({ severity: "???" })];
    const strip = summaryStrip({ host: "t1.example.test:8080", round: 7, maxRounds: 5, confidence: 0.8, cards, halted: false });
    assert.equal(strip.rounds, "5/5");
    assert.equal(strip.confidence, "80%");
    assert.deepEqual(strip.findings.map((f) => [f.severity, f.count, f.icon]), [
      ["critical", 2, SEVERITY_ICON.critical],
      ["low", 1, SEVERITY_ICON.low],
      ["unknown", 1, SEVERITY_ICON.unknown],
    ]);
    assert.equal(strip.killSwitch.armed, true);
    assert.equal(summaryStrip({ host: null, round: 0, maxRounds: 5, confidence: null, cards: [], halted: true }).killSwitch.armed, false);
    assert.equal(summaryStrip({ host: null, round: 0, maxRounds: 5, confidence: null, cards: [], halted: false }).confidence, "no score yet");
  });

  it("every severity has its own icon, so colour is never the only cue", () => {
    assert.equal(new Set(Object.values(SEVERITY_ICON)).size, Object.values(SEVERITY_ICON).length);
  });
});

describe("keyboard shortcuts", () => {
  const key = (k: string, over: Partial<KeyInfo> = {}): KeyInfo => ({ key: k, ctrl: false, alt: false, meta: false, repeat: false, targetTag: "BODY", editable: false, ...over });

  it("maps keys on the Review tab", () => {
    assert.equal(shortcutAction(key("j"), "review"), "next");
    assert.equal(shortcutAction(key("ArrowDown"), "review"), "next");
    assert.equal(shortcutAction(key("k"), "review"), "previous");
    assert.equal(shortcutAction(key("A"), "review"), "approve");
    assert.equal(shortcutAction(key("r"), "review"), "reject");
  });

  it("does nothing elsewhere, while typing, with modifiers, or when a key is held", () => {
    assert.equal(shortcutAction(key("a"), "live"), null);
    assert.equal(shortcutAction(key("a", { targetTag: "INPUT" }), "review"), null);
    assert.equal(shortcutAction(key("a", { targetTag: "SELECT" }), "review"), null);
    assert.equal(shortcutAction(key("a", { editable: true }), "review"), null);
    assert.equal(shortcutAction(key("a", { ctrl: true }), "review"), null);
    assert.equal(shortcutAction(key("r", { meta: true }), "review"), null);
    assert.equal(shortcutAction(key("a", { repeat: true }), "review"), null);
  });

  it("? opens help from any tab; unknown keys do nothing", () => {
    assert.equal(shortcutAction(key("?"), "live"), "help");
    assert.equal(shortcutAction(key("x"), "review"), null);
  });

  it("moves focus with wrap-around", () => {
    assert.equal(stepFocus(-1, 3, 1), 0);
    assert.equal(stepFocus(-1, 3, -1), 2);
    assert.equal(stepFocus(2, 3, 1), 0);
    assert.equal(stepFocus(0, 3, -1), 2);
    assert.equal(stepFocus(0, 0, 1), -1);
  });
});

describe("safety list", () => {
  it("is status only: four items, a one-line explanation each, no switches", () => {
    const items = safetyItems({ tools: ["a", "b", "c", "d"], scopeCount: 2, pending: 3, halted: false });
    assert.deepEqual(items.map((i) => i.id), ["readonly", "scope", "human", "kill"]);
    assert.ok(items.every((i) => i.ok && i.detail.length > 20 && !/\n/.test(i.detail)));
    assert.match(items[0]?.label ?? "", /Read-only tools only \(4\)/);
    assert.match(items[1]?.label ?? "", /2 sites/);
    assert.match(items[2]?.label ?? "", /3 waiting/);
    assert.ok(items.every((item) => !("toggle" in item) && !("enabled" in item)));
  });

  it("shows the halted state and the empty scope honestly", () => {
    const items = safetyItems({ tools: [], scopeCount: 0, pending: 0, halted: true });
    assert.equal(items[3]?.ok, false);
    assert.match(items[3]?.label ?? "", /HALTED/);
    assert.match(items[1]?.label ?? "", /nothing is captured/);
  });
});

// ---------------------------------------------------------------------- accessibility basics

const html = readFileSync(join(root, "public", "sidepanel.html"), "utf8");
const css = readFileSync(join(root, "public", "sidepanel.css"), "utf8");

describe("accessibility basics of the panel page", () => {
  it("declares a language and a title", () => {
    assert.match(html, /<html lang="en"/);
    assert.match(html, /<title>[^<]+<\/title>/);
  });

  it("every input, select and textarea has a label", () => {
    const controls = [...html.matchAll(/<(input|select|textarea)\b([^>]*)>/g)];
    assert.ok(controls.length >= 6);
    for (const [, tag, attrs] of controls) {
      const id = /\bid="([^"]+)"/.exec(attrs ?? "")?.[1];
      const labelled =
        /aria-label="[^"]+"/.test(attrs ?? "") ||
        (id !== undefined && new RegExp(`<label[^>]*for="${id}"`).test(html)) ||
        (id !== undefined && new RegExp(`<label[^>]*>[^]*?id="${id}"[^]*?</label>`).test(html));
      assert.ok(labelled, `${tag} ${id ?? "(no id)"} has no label`);
    }
  });

  it("every button has visible text or an aria-label", () => {
    for (const match of html.matchAll(/<button\b([^>]*)>([^]*?)<\/button>/g)) {
      const attrs = match[1] ?? "";
      const text = (match[2] ?? "").replace(/<[^>]+>/g, "").trim();
      assert.ok(text.length > 0 || /aria-label(?:ledby)?="[^"]+"/.test(attrs), `button without a name: ${attrs}`);
    }
  });

  it("uses native controls: no click handlers on divs, no positive tabindex, screens are labelled", () => {
    assert.doesNotMatch(html, /\sonclick=/i);
    assert.doesNotMatch(html, /tabindex="[1-9]/);
    assert.match(html, /<main\b/);
    const screens = [...html.matchAll(/<section class="screen"([^>]*)>/g)];
    assert.equal(screens.length, 6, "six screens: connect, add, scanning, report, issue, settings");
    for (const [, attrs] of screens) assert.match(attrs ?? "", /aria-labelledby="[^"]+"/);
    const views = readFileSync(join(root, "src", "sidepanel", "views.ts"), "utf8");
    assert.doesNotMatch(views, /h\("div",\s*\{[^}]*on:\s*\{\s*click/);
  });

  it("the checking switch and the stop button are real buttons", () => {
    assert.match(html, /<button id="checking-toggle"[^>]*role="switch"[^>]*aria-checked=/);
    assert.match(html, /<button id="stop-all"/);
  });

  it("every screen has exactly one h1", () => {
    for (const [, body] of html.matchAll(/<section class="screen"[^>]*>([\s\S]*?)<\/section>/g)) {
      assert.equal([...(body ?? "").matchAll(/<h1\b/g)].length, 1);
    }
  });

  it("loads only bundled fonts and has no inline styles or remote assets", () => {
    assert.doesNotMatch(html, /\sstyle=/i);
    assert.doesNotMatch(html + css, /fonts\.(googleapis|gstatic)\.com/);
    for (const [, file] of css.matchAll(/url\("([^"]+\.woff2)"\)/g)) {
      assert.ok(existsSync(join(root, "public", file as string)), `missing font file ${file}`);
    }
    assert.ok(existsSync(join(root, "public", "fonts", "Archivo-OFL.txt")), "the font licence ships with the font");
  });

  it("has a print stylesheet that shows only the report", () => {
    assert.match(css, /@media print/);
    assert.match(css, /\.app[^{]*\{[^}]*display:\s*none/);
    assert.match(html, /id="print-report"/);
  });

  it("respects reduced motion", () => {
    assert.match(css, /prefers-reduced-motion: reduce/);
  });
});

function tokens(block: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of block.matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)) out[m[1] as string] = m[2] as string;
  return out;
}

function luminance(hex: string): number {
  const channel = (i: number): number => {
    const v = parseInt(hex.slice(1 + i * 2, 3 + i * 2), 16) / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2);
}

export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

describe("colour contrast of the theme tokens (WCAG AA, 4.5:1 for text)", () => {
  const light = tokens(/:root\s*\{([^}]*)\}/.exec(css)?.[1] ?? "");

  it("the panel is light only and says so", () => {
    assert.match(css, /color-scheme:\s*light/);
    assert.doesNotMatch(css, /data-theme="dark"/);
  });

  it("readable text pairs", () => {
    assert.ok(Object.keys(light).length > 15, "theme tokens were not parsed");
    const pairs: Array<[string, string]> = [
      ["text", "bg"], ["text", "surface-2"], ["text-2", "bg"], ["text-2", "surface-2"],
      ["muted", "bg"], ["muted", "surface-2"],
      ["accent", "bg"], ["accent", "accent-soft"], ["accent-text", "accent"], ["accent-text", "accent-hover"],
      ["good", "good-soft"], ["bad", "bg"], ["bad", "bad-soft"], ["bad-text", "bad"],
      ["warn", "bg"], ["warn", "warn-soft"], ["warn-text", "warn-soft"],
    ];
    for (const [fg, bg] of pairs) {
      const ratio = contrast(light[fg] as string, light[bg] as string);
      assert.ok(ratio >= 4.5, `${fg} on ${bg} is ${ratio.toFixed(2)}:1`);
    }
  });
});

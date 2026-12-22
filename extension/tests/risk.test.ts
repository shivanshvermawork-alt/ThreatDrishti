import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

import type { ReviewCardPayload } from "../src/shared/protocol";
import { groupBySeverity } from "../src/sidepanel/grouping";
import {
  comparatorFor,
  hasRiskSignal,
  riskBadges,
  sortCards,
  topRisks,
} from "../src/sidepanel/risk";

function card(over: Partial<ReviewCardPayload> & { id: string }): ReviewCardPayload {
  const { id, ...rest } = over;
  return {
    finding_id: id,
    title: id,
    severity: "high",
    cve_id: id,
    cvss_v3_score: 7,
    confidence: 0.8,
    confidence_breakdown: {},
    evidence: [],
    description: "",
    technology: "x",
    version: "1",
    below_threshold: false,
    status: "pending",
    matched_rule: null,
    nvd_data_as_of: null,
    target_url: null,
    ...rest,
  };
}

const kev = { status: "listed" as const, text: "in the CISA KEV catalog (added 2026-10-01)" };
const noKev = { status: "not_listed" as const, text: "not in the CISA KEV catalog as of 2026-10-13" };
const noData = { status: "no_data" as const, text: "no KEV data loaded" };
const epss = (p: number) => ({ status: "scored" as const, percentile: p, score: p / 2, text: `EPSS ${p}` });
const noEpss = { status: "no_data" as const, text: "no EPSS data" };

describe("risk order", () => {
  it("matches the backend on the shared golden vectors", () => {
    const golden = JSON.parse(
      readFileSync(join(process.cwd(), "tests", "golden", "risk-order.json"), "utf8"),
    ) as { cards: Array<Record<string, unknown>>; expected_order: string[] };
    const cards = golden.cards.map((c) =>
      card({ id: String(c["cve_id"]), cvss_v3_score: c["cvss_v3_score"] as number | null, risk: c["risk"] as ReviewCardPayload["risk"] }),
    );
    assert.deepEqual(sortCards(cards, "risk").map((c) => c.cve_id), golden.expected_order);
    assert.deepEqual(sortCards([...cards].reverse(), "risk").map((c) => c.cve_id), golden.expected_order);
  });

  it("sorting never adds or removes a card", () => {
    const cards = [
      card({ id: "A", risk: { kev, epss: epss(0.1) } }),
      card({ id: "B", risk: { kev: noData, epss: noEpss } }),
      card({ id: "C" }),
    ];
    for (const mode of ["risk", "cvss", "newest"] as const) {
      assert.deepEqual(sortCards(cards, mode).map((c) => c.finding_id).sort(), ["A", "B", "C"]);
    }
  });

  it("cvss mode ignores risk, newest mode orders by creation time", () => {
    const a = card({ id: "A", cvss_v3_score: 5, risk: { kev, epss: epss(0.9) }, created_at: "2026-10-01T00:00:00Z" });
    const b = card({ id: "B", cvss_v3_score: 9, created_at: "2026-10-03T00:00:00Z" });
    assert.deepEqual(sortCards([a, b], "cvss").map((c) => c.finding_id), ["B", "A"]);
    assert.deepEqual(sortCards([a, b], "risk").map((c) => c.finding_id), ["A", "B"]);
    assert.deepEqual(sortCards([a, b], "newest").map((c) => c.finding_id), ["B", "A"]);
  });

  it("the severity groups use the selected order and keep every card", () => {
    const cards = [
      card({ id: "A", cvss_v3_score: 9, risk: { kev: noKev, epss: epss(0.1) } }),
      card({ id: "B", cvss_v3_score: 5, risk: { kev, epss: epss(0.2) } }),
    ];
    const groups = groupBySeverity(cards, 5, comparatorFor("risk"));
    assert.deepEqual(groups[0]?.top.map((c) => c.finding_id), ["B", "A"]);
    assert.equal(groupBySeverity(cards, 5, comparatorFor("cvss"))[0]?.top[0]?.finding_id, "A");
  });
});

describe("top risks", () => {
  it("lists only pending cards that have a real signal, at most three, in risk order", () => {
    const cards = [
      card({ id: "A", risk: { kev: noKev, epss: epss(0.95) } }),
      card({ id: "B", risk: { kev, epss: noEpss } }),
      card({ id: "C", risk: { kev: noData, epss: noEpss } }),
      card({ id: "D", status: "approved", risk: { kev, epss: epss(1) } }),
      card({ id: "E", risk: { kev: noKev, epss: epss(0.5) } }),
      card({ id: "F", risk: { kev: noKev, epss: epss(0.4) } }),
    ];
    assert.deepEqual(topRisks(cards).map((c) => c.finding_id), ["B", "A", "E"]);
    assert.deepEqual(topRisks([card({ id: "X" })]), []);
  });

  it("recognises a signal", () => {
    assert.equal(hasRiskSignal(card({ id: "A", risk: { kev: noKev, epss: noEpss } })), false);
    assert.equal(hasRiskSignal(card({ id: "A", risk: { kev: noKev, epss: epss(0.1) } })), true);
  });
});

describe("badge wording", () => {
  it("shows the actively-exploited badge only for a KEV listing", () => {
    const listed = riskBadges(card({ id: "A", risk: { kev: { ...kev, ransomware: "Known" }, epss: epss(0.95) } }));
    assert.equal(listed.kev.label, "Actively exploited (CISA KEV)");
    assert.match(listed.kev.text, /known ransomware use/);
    assert.equal(listed.epss.percent, 95);
    assert.equal(listed.epss.tone, "alert");
  });

  it("never turns missing data into reassurance or a zero", () => {
    const absent = riskBadges(card({ id: "A", risk: { kev: noKev, epss: noEpss } }));
    assert.equal(absent.kev.label, "Not in KEV catalog");
    assert.match(absent.kev.text, /as of 2026-10-13/);
    assert.doesNotMatch(`${absent.kev.label} ${absent.kev.text}`, /safe|not exploited/i);
    assert.equal(absent.epss.percent, null);
    assert.equal(absent.epss.label, "No EPSS data");
    const none = riskBadges(card({ id: "B" }));
    assert.equal(none.kev.label, "No KEV data");
    assert.equal(none.epss.label, "No EPSS data");
  });
});

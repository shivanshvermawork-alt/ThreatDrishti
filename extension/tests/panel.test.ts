import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { Envelope, MessageType, ReviewCardPayload } from "../src/shared/protocol";
import {
  TOP_PER_GROUP,
  compareCards,
  countByStatus,
  filterCards,
  formatCvss,
  formatTimestamp,
  groupBySeverity,
  isCveId,
  normalizeSeverity,
} from "../src/sidepanel/grouping";
import {
  MAX_STREAM_ITEMS,
  applyEnvelope,
  applyHalt,
  cardList,
  initialState,
  markBusy,
} from "../src/sidepanel/store";

function card(overrides: Partial<ReviewCardPayload> & { n: number }): ReviewCardPayload {
  const { n, ...rest } = overrides;
  return {
    finding_id: `f${n}`,
    title: `Apache 2.4.49: CVE-2021-${String(n).padStart(4, "0")}`,
    severity: "high",
    cve_id: `CVE-2021-${String(n).padStart(4, "0")}`,
    cvss_v3_score: 7.5,
    confidence: 0.8,
    confidence_breakdown: {},
    evidence: [],
    description: "d",
    technology: "Apache HTTP Server",
    version: "2.4.49",
    below_threshold: false,
    status: "pending",
    matched_rule: null,
    nvd_data_as_of: null,
    target_url: null,
    ...rest,
  };
}

function envelope(type: MessageType, payload: Record<string, unknown>, seq = 1): Envelope {
  return { type, session_id: "s", seq, timestamp: "2026-10-14T09:30:00.000Z", payload };
}

describe("grouping review cards by severity", () => {
  const cards = [
    ...Array.from({ length: 88 }, (_, i) =>
      card({ n: i + 1, severity: i < 3 ? "critical" : i < 40 ? "high" : "medium", cvss_v3_score: 9.8 - (i % 90) / 10 }),
    ),
    card({ n: 200, severity: "low", cvss_v3_score: 3.1 }),
    card({ n: 201, severity: "weird", cvss_v3_score: null }),
  ];

  it("orders groups critical > high > medium > low > unknown and skips empty ones", () => {
    const groups = groupBySeverity(cards);
    assert.deepEqual(groups.map((g) => g.severity), ["critical", "high", "medium", "low", "unknown"]);
    assert.deepEqual(groupBySeverity([card({ n: 1, severity: "low" })]).map((g) => g.severity), ["low"]);
    assert.deepEqual(groupBySeverity([]), []);
  });

  it("shows the top 5 by CVSS and keeps the rest for expansion", () => {
    const high = groupBySeverity(cards).find((g) => g.severity === "high");
    assert.ok(high);
    assert.equal(high.top.length, TOP_PER_GROUP);
    assert.equal(high.total, 37);
    assert.equal(high.rest.length, 32);
    const scores = [...high.top, ...high.rest].map((c) => c.cvss_v3_score ?? -1);
    assert.deepEqual(scores, [...scores].sort((a, b) => b - a), "sorted by CVSS descending");
    assert.ok(Math.min(...high.top.map((c) => c.cvss_v3_score ?? -1)) >= Math.max(...high.rest.map((c) => c.cvss_v3_score ?? -1)));
  });

  it("nothing is lost: every card lands in exactly one group", () => {
    const groups = groupBySeverity(cards);
    const ids = groups.flatMap((g) => [...g.top, ...g.rest]).map((c) => c.finding_id);
    assert.equal(ids.length, cards.length);
    assert.equal(new Set(ids).size, cards.length);
  });

  it("sorts missing scores last and breaks ties by confidence then id", () => {
    const sorted = [
      card({ n: 3, cvss_v3_score: null }),
      card({ n: 2, cvss_v3_score: 7.5, confidence: 0.8 }),
      card({ n: 1, cvss_v3_score: 7.5, confidence: 1.0 }),
      card({ n: 4, cvss_v3_score: 9.0 }),
    ].sort(compareCards);
    assert.deepEqual(sorted.map((c) => c.finding_id), ["f4", "f1", "f2", "f3"]);
  });

  it("normalises severity labels", () => {
    assert.equal(normalizeSeverity("CRITICAL"), "critical");
    assert.equal(normalizeSeverity(" High "), "high");
    assert.equal(normalizeSeverity("none"), "unknown");
    assert.equal(normalizeSeverity(null), "unknown");
  });

  it("filters and counts by review status", () => {
    const mixed = [card({ n: 1 }), card({ n: 2, status: "approved" }), card({ n: 3, status: "rejected" })];
    assert.deepEqual(countByStatus(mixed), { pending: 1, approved: 1, rejected: 1 });
    assert.deepEqual(filterCards(mixed, "approved").map((c) => c.finding_id), ["f2"]);
    assert.equal(filterCards(mixed, "all").length, 3);
  });
});

describe("formatting", () => {
  it("formats timestamps and scores", () => {
    assert.equal(formatTimestamp("2026-10-14T08:00:00+00:00"), "2026-10-14 08:00 UTC");
    assert.equal(formatTimestamp(null), "not recorded");
    assert.equal(formatTimestamp("garbage"), "garbage");
    assert.equal(formatCvss(9.8), "9.8");
    assert.equal(formatCvss(7), "7.0");
    assert.equal(formatCvss(null), "n/a");
  });

  it("only treats well-formed ids as CVE ids (they become links)", () => {
    assert.ok(isCveId("CVE-2021-41773"));
    assert.ok(!isCveId("CVE-21-1"));
    assert.ok(!isCveId('CVE-2021-41773"><script>'));
    assert.ok(!isCveId(null));
  });
});

describe("stream reducer", () => {
  it("tracks the run: started, rounds, confidence, finished", () => {
    let s = initialState();
    s = applyEnvelope(s, envelope("agent_status", { state: "started", url: "http://t1.example.test:8080/", max_rounds: 5 }));
    assert.equal(s.run.state, "running");
    assert.equal(s.target, "t1.example.test:8080");

    s = applyEnvelope(s, envelope("agent_thought", { round: 1, text: "Fingerprint the page first." }));
    s = applyEnvelope(s, envelope("round_summary", { round: 1, max_rounds: 5, confidence: 0.4, open_hypotheses: 1, tool_calls_used: 1, stop_threshold: 0.8 }));
    s = applyEnvelope(s, envelope("round_summary", { round: 2, max_rounds: 5, confidence: 0.8, open_hypotheses: 0, tool_calls_used: 3, stop_threshold: 0.8 }));
    assert.equal(s.run.round, 2);
    assert.deepEqual(s.run.confidence.map((c) => [c.round, c.value]), [[1, 0.4], [2, 0.8]]);
    assert.equal(s.run.toolCalls, 3);

    s = applyEnvelope(s, envelope("agent_status", { state: "finished", status: "completed", stop_reason: "converged", rounds: 2, findings: 7, rejected_candidates: 1, unresolved: [] }));
    assert.equal(s.run.state, "finished");
    assert.equal(s.run.stopReason, "converged");
    assert.equal(s.run.findings, 7);
    assert.match(s.stream.at(-1)?.text ?? "", /7 finding\(s\) for review, 1 candidate/);
  });

  it("marks a run whose findings do not cover the matcher's CVEs as incomplete", () => {
    let s = initialState();
    s = applyEnvelope(s, envelope("agent_status", { state: "started", url: "http://t1.example.test:8080/", max_rounds: 5 }));
    s = applyEnvelope(s, envelope("agent_status", { state: "finished", status: "completed", stop_reason: "converged", rounds: 2, findings: 10, rejected_candidates: 0, unresolved: [], incomplete: true }));
    assert.equal(s.run.incomplete, true);
    assert.match(s.stream.at(-1)?.text ?? "", /INCOMPLETE/);
    s = applyEnvelope(s, envelope("agent_status", { state: "started", max_rounds: 5 }));
    assert.equal(s.run.incomplete, false);
  });

  it("a new run resets the confidence meter", () => {
    let s = initialState();
    s = applyEnvelope(s, envelope("round_summary", { round: 1, max_rounds: 5, confidence: 0.6, open_hypotheses: 1, tool_calls_used: 1, stop_threshold: 0.8 }));
    s = applyEnvelope(s, envelope("agent_status", { state: "started", url: "http://a.test/", max_rounds: 5 }));
    assert.deepEqual(s.run.confidence, []);
    assert.equal(s.run.round, 0);
  });

  it("separates system lines from model thoughts and keeps tool calls and results", () => {
    let s = initialState();
    s = applyEnvelope(s, envelope("agent_thought", { round: 1, text: "[system] The language model could not be used; stopping safely." }));
    s = applyEnvelope(s, envelope("tool_call", { call_id: "c1", round: 1, tool: "nvd_cve_search", arguments: { vendor: "apache" } }));
    s = applyEnvelope(s, envelope("tool_result", { call_id: "c1", tool: "nvd_cve_search", status: "ok", result: { lookup_status: "ok", total_matches: 88 } }));
    s = applyEnvelope(s, envelope("tool_result", { call_id: "c2", tool: "exposure_lookup", status: "refused", result: { reason: "out_of_scope" } }));
    assert.deepEqual(s.stream.map((i) => i.kind), ["system", "tool_call", "tool_result", "tool_result"]);
    assert.equal(s.stream[0]?.text, "The language model could not be used; stopping safely.");
    assert.match(s.stream[2]?.text ?? "", /88 CVE\(s\) matched/);
    assert.equal(s.stream[3]?.status, "refused");
  });

  it("drops the loop's closing line: agent_status already carries it", () => {
    const s = applyEnvelope(
      initialState(),
      envelope("agent_thought", { round: 2, text: "[system] Run finished (converged) after 2 round(s)." }),
    );
    assert.equal(s.stream.length, 0);
  });

  it("stores review cards once and updates them in place after a decision", () => {
    let s = initialState();
    s = applyEnvelope(s, envelope("review_card", card({ n: 1 }) as unknown as Record<string, unknown>));
    s = applyEnvelope(s, envelope("review_card", card({ n: 2 }) as unknown as Record<string, unknown>));
    s = markBusy(s, "f1");
    assert.deepEqual(s.busy, ["f1"]);
    s = applyEnvelope(s, envelope("review_card", card({ n: 1, status: "approved" }) as unknown as Record<string, unknown>));
    assert.deepEqual(s.busy, []);
    assert.deepEqual(cardList(s).map((c) => [c.finding_id, c.status]), [["f1", "approved"], ["f2", "pending"]]);
  });

  it("an error clears in-flight decisions and is shown", () => {
    let s = markBusy(initialState(), "f1");
    s = applyEnvelope(s, envelope("error", { code: "already_reviewed", message: "finding is already approved" }));
    assert.deepEqual(s.busy, []);
    assert.equal(s.stream.at(-1)?.kind, "error");
  });

  it("ignores heartbeats, acks and unknown messages", () => {
    const s = initialState();
    assert.equal(applyEnvelope(s, envelope("heartbeat", {})), s);
    assert.equal(applyEnvelope(s, envelope("telemetry_ack", { ref_seq: 1, audit_id: 2 })), s);
  });

  it("caps the stream", () => {
    let s = initialState();
    for (let i = 0; i < MAX_STREAM_ITEMS + 50; i += 1) {
      s = applyEnvelope(s, envelope("agent_thought", { round: 1, text: `t${i}` }));
    }
    assert.equal(s.stream.length, MAX_STREAM_ITEMS);
    assert.equal(s.stream.at(-1)?.text, `t${MAX_STREAM_ITEMS + 49}`);
  });

  it("halt marks the state HALTED, stops the running agent and records it", () => {
    let s = initialState();
    s = applyEnvelope(s, envelope("agent_status", { state: "started", url: "http://a.test/", max_rounds: 5 }));
    s = markBusy(s, "f1");
    s = applyHalt(s, { halted: true, at: "2026-10-14T09:31:00.000Z", reason: "kill switch pressed" });
    assert.equal(s.conn.status, "halted");
    assert.equal(s.halted.halted, true);
    assert.equal(s.run.state, "finished");
    assert.equal(s.run.stopReason, "halted");
    assert.deepEqual(s.busy, []);
    assert.equal(s.stream.at(-1)?.title, "HALTED");
    s = applyHalt(s, { halted: false, at: null, reason: null });
    assert.equal(s.halted.halted, false);
    assert.equal(s.stream.at(-1)?.title, "Re-armed");
  });
});

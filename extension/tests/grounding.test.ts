import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { groundingView, type ArmOverall, type ComparisonData } from "../src/sidepanel/grounding";

const arm = (fab: number | null, inap: number | null, app: number | null, recall: number | null): ArmOverall => ({
  returned: { mean: 10 },
  fabricated_rate: { mean: fab },
  inapplicable_rate: { mean: inap },
  applicable_rate: { mean: app },
  recall: { mean: recall },
});

describe("grounding panel data", () => {
  it("shows the provider and model from the declared source, or says the model was not recorded", () => {
    const base = {
      status: "measured",
      provider: "gemini",
      runs: 3,
      fixtures: "5 synthetic fixtures",
      started_at: "2026-10-15T16:15:08+00:00",
      arms: { unguarded: { status: "measured" }, grounded: { status: "measured" } },
      overall: { unguarded: arm(0.1, 0.2, 0.7, 0.5), grounded: arm(0, 0, 1, 1) },
    };
    const live = groundingView({
      ...base,
      source: { results_file: "evaluation/results/x/results.json", provider: "gemini", model: "gem-1", repeat: 3, label: "LIVE GEMINI RUN: MEASURED" },
    });
    assert.match(live.provenance, /provider gemini \(gem-1\), 2026-10-15/);
    const old = groundingView({ ...base, source: { provider: "gemini", model: "not recorded" } });
    assert.match(old.provenance, /provider gemini \(model not recorded\), 2026-10-15/);
    const mock = groundingView({
      ...base,
      status: "pipeline test",
      provider: "mock",
      stamp: "pipeline test, not a measurement of LLM behaviour",
      arms: { unguarded: { status: "not measured" }, grounded: { status: "pipeline test" } },
      source: { provider: "mock", model: "not applicable (mock provider)", label: "PIPELINE TEST" },
    });
    assert.match(mock.provenance, /provider mock, 2026-10-15/);
    assert.equal(mock.stamp, "pipeline test, not a measurement of LLM behaviour");
  });

  it("names the model when the comparison records it", () => {
    const view = groundingView({
      status: "measured",
      provider: "gemini",
      model: "gemini-test-model",
      runs: 1,
      fixtures: "5 synthetic fixtures",
      started_at: "2026-10-20T08:00:00+00:00",
      arms: { unguarded: { status: "measured" }, grounded: { status: "measured" } },
      overall: { unguarded: arm(0.1, 0.2, 0.7, 0.5), grounded: arm(0, 0, 1, 1) },
    });
    assert.match(view.provenance, /provider gemini \(gemini-test-model\), 2026-10-20/);
  });

  it("shows provenance and both arms for a measured live comparison", () => {
    const view = groundingView({
      status: "measured",
      provider: "gemini",
      runs: 3,
      fixtures: "5 synthetic fixtures",
      started_at: "2026-10-20T08:00:00+00:00",
      arms: { unguarded: { status: "measured" }, grounded: { status: "measured" } },
      overall: { unguarded: arm(0.25, 0.5, 0.25, 0.1), grounded: arm(0, 0.01, 0.99, 1) },
    });
    assert.ok(view.available && view.stamp === null && view.note === null);
    assert.match(view.provenance, /Measured on 5 synthetic fixtures, 3 run\(s\) per target, provider gemini, 2026-10-20/);
    assert.deepEqual(view.rows.map((r) => r.label), ["Without the gate (model alone)", "With the gate (grounded)"]);
    assert.equal(view.rows[0]?.fabricated, "25.0%");
    assert.equal(view.rows[1]?.applicable, "99.0%");
  });

  it("a mock comparison keeps its stamp and says the unguarded arm was not measured", () => {
    const data: ComparisonData = {
      status: "pipeline test",
      stamp: "pipeline test, not a measurement of LLM behaviour",
      provider: "mock",
      runs: 2,
      fixtures: "5 synthetic fixtures",
      arms: { unguarded: { status: "not measured", reason: "needs a live model" }, grounded: { status: "pipeline test" } },
      overall: { grounded: arm(0, 0.0056, 0.9944, 1) },
    };
    const view = groundingView(data);
    assert.equal(view.stamp, "pipeline test, not a measurement of LLM behaviour");
    assert.equal(view.rows.length, 1);
    assert.match(view.note ?? "", /Without the gate: not measured/);
  });

  it("missing data is n/a, never zero; no file means unavailable", () => {
    const view = groundingView({
      status: "pipeline test",
      arms: { unguarded: { status: "not measured" }, grounded: { status: "pipeline test" } },
      overall: { grounded: arm(null, null, null, null) },
    });
    assert.deepEqual(view.rows[0], { label: "With the gate (grounded)", fabricated: "n/a", inapplicable: "n/a", applicable: "n/a", recall: "n/a" });
    assert.equal(groundingView(null).available, false);
    assert.equal(groundingView({ status: "not available" }).available, false);
  });

  it("contains no hard-coded percentages of its own", () => {
    const view = groundingView({
      status: "measured",
      arms: { unguarded: { status: "measured" }, grounded: { status: "measured" } },
      overall: { unguarded: arm(0.5, 0.25, 0.25, 0.5), grounded: arm(0, 0, 1, 1) },
    });
    assert.equal(view.rows[0]?.fabricated, "50.0%");
    assert.notEqual(view.rows[0]?.fabricated, view.rows[1]?.fabricated);
  });
});

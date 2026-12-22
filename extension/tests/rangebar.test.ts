import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { barGeometry, type BarRange, type RangeBarData } from "../src/sidepanel/rangebar";

function range(over: Partial<BarRange>): BarRange {
  return { exact: false, lower: "2.4.0", lower_inclusive: true, upper: "2.4.50", upper_inclusive: false, position: 0.5, text: "t", ...over };
}
const bar = (...ranges: BarRange[]): RangeBarData => ({ observed: "2.4.25", ranges, text: "alt" });

describe("version range bar geometry", () => {
  it("places the observed marker inside a closed range, with bound labels", () => {
    const [g] = barGeometry(bar(range({ position: 0.25 })));
    assert.ok(g);
    assert.equal(g.lowerLabel, "≥ 2.4.0");
    assert.equal(g.upperLabel, "< 2.4.50");
    assert.ok(g.markerPct > g.leftPct && g.markerPct < g.leftPct + g.widthPct);
    assert.equal(g.openStart || g.openEnd, false);
  });

  it("inclusive upper bound uses the less-or-equal sign", () => {
    const [g] = barGeometry(bar(range({ upper_inclusive: true, lower_inclusive: false })));
    assert.equal(g?.upperLabel, "≤ 2.4.50");
    assert.equal(g?.lowerLabel, "> 2.4.0");
  });

  it("open-ended ranges say so in words and run to the track edge", () => {
    const [g] = barGeometry(bar(range({ upper: null, position: null })));
    assert.equal(g?.upperLabel, "no upper limit");
    assert.equal(g?.openEnd, true);
    assert.equal((g?.leftPct ?? 0) + (g?.widthPct ?? 0), 100);
    const [h] = barGeometry(bar(range({ lower: null, position: null })));
    assert.equal(h?.lowerLabel, "no lower bound");
    assert.equal(h?.leftPct, 0);
  });

  it("an exact match is a narrow zone with the version as its label", () => {
    const [g] = barGeometry(bar(range({ exact: true, lower: "2.4.49", upper: "2.4.49", position: null })));
    assert.equal(g?.lowerLabel, "= 2.4.49");
    assert.equal(g?.markerPct, 50);
  });

  it("several ranges give several bars, and no data gives none", () => {
    assert.equal(barGeometry(bar(range({}), range({ exact: true, lower: "2.4.25" }))).length, 2);
    assert.deepEqual(barGeometry(null), []);
    assert.deepEqual(barGeometry(undefined), []);
  });

  it("clamps a wild position and keeps the text alternative", () => {
    const [g] = barGeometry(bar(range({ position: 7, text: "Observed 2.4.25 lies in the range." })));
    assert.ok(g && g.markerPct <= g.leftPct + g.widthPct);
    assert.equal(g?.text, "Observed 2.4.25 lies in the range.");
  });
});

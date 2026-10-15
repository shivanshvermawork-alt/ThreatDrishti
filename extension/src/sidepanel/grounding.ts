// "Why grounding matters": the latest committed grounded-vs-unguarded comparison, shown with its
// provenance. Nothing here is a typed-in number: every value comes from the comparison file the
// benchmark runner wrote; an arm that was not measured says so.

export interface Spread {
  mean: number | null;
}

export interface ArmOverall {
  returned: Spread;
  fabricated_rate: Spread;
  inapplicable_rate: Spread;
  applicable_rate: Spread;
  recall: Spread;
}

export interface ComparisonData {
  status?: string; // "measured" | "pipeline test" | "not available"
  stamp?: string | null;
  provider?: string;
  model?: string | null;
  runs?: number;
  fixtures?: string;
  started_at?: string;
  arms?: { unguarded?: { status: string; reason?: string }; grounded?: { status: string } };
  overall?: { unguarded?: ArmOverall; grounded?: ArmOverall };
}

export interface GroundingRow {
  label: string;
  fabricated: string;
  inapplicable: string;
  applicable: string;
  recall: string;
}

export interface GroundingView {
  available: boolean;
  headline: string;
  provenance: string;
  stamp: string | null;
  rows: GroundingRow[];
  note: string | null;
}

function pct(value: number | null | undefined): string {
  return typeof value === "number" ? `${(value * 100).toFixed(1)}%` : "n/a";
}

function row(label: string, arm: ArmOverall): GroundingRow {
  return {
    label,
    fabricated: pct(arm.fabricated_rate.mean),
    inapplicable: pct(arm.inapplicable_rate.mean),
    applicable: pct(arm.applicable_rate.mean),
    recall: pct(arm.recall.mean),
  };
}

export function groundingView(data: ComparisonData | null | undefined): GroundingView {
  if (!data || data.status === "not available" || !data.overall?.grounded) {
    return {
      available: false,
      headline: "Why grounding matters",
      provenance: "No comparison has been run yet.",
      stamp: null,
      rows: [],
      note: "Run: python evaluation\\run_benchmark.py --compare",
    };
  }
  const date = data.started_at ? data.started_at.slice(0, 10) : "date unknown";
  const rows: GroundingRow[] = [];
  const unguarded = data.arms?.unguarded;
  if (unguarded?.status === "measured" && data.overall.unguarded) {
    rows.push(row("Without the gate (model alone)", data.overall.unguarded));
  }
  rows.push(row("With the gate (grounded)", data.overall.grounded));
  return {
    available: true,
    headline: "Why grounding matters",
    provenance: `Measured on ${data.fixtures ?? "unknown fixtures"}, ${data.runs ?? "?"} run(s) per target, provider ${data.provider ?? "unknown"}${data.model ? ` (${data.model})` : ""}, ${date}.`,
    stamp: data.stamp ?? null,
    rows,
    note:
      unguarded?.status === "measured"
        ? null
        : `Without the gate: not measured. ${unguarded?.reason ?? "needs a live model run"}.`,
  };
}

// Grouping of review cards by severity. A target such as Apache 2.4.49 can match ~88 CVEs, so the
// panel shows each severity group's top N by CVSS and lets the reviewer expand the rest.

import type { FindingStatus, ReviewCardPayload } from "../shared/protocol";

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "unknown"] as const;
export type Severity = (typeof SEVERITY_ORDER)[number];
export const TOP_PER_GROUP = 5;

export function normalizeSeverity(value: string | null | undefined): Severity {
  const v = (value ?? "").trim().toLowerCase();
  return (SEVERITY_ORDER as readonly string[]).includes(v) ? (v as Severity) : "unknown";
}

/** Highest CVSS first, cards without a score last; ties by confidence, then CVE id (stable). */
export function compareCards(a: ReviewCardPayload, b: ReviewCardPayload): number {
  const sa = a.cvss_v3_score ?? -1;
  const sb = b.cvss_v3_score ?? -1;
  if (sa !== sb) return sb - sa;
  if (a.confidence !== b.confidence) return b.confidence - a.confidence;
  return (a.cve_id ?? a.finding_id).localeCompare(b.cve_id ?? b.finding_id);
}

export interface SeverityGroup {
  severity: Severity;
  total: number;
  top: ReviewCardPayload[];
  rest: ReviewCardPayload[];
}

export type StatusFilter = FindingStatus | "all";

export function filterCards(
  cards: readonly ReviewCardPayload[],
  filter: StatusFilter,
): ReviewCardPayload[] {
  return filter === "all" ? [...cards] : cards.filter((card) => card.status === filter);
}

/** Non-empty groups in severity order, each split into the top N by CVSS and the rest. */
export function groupBySeverity(
  cards: readonly ReviewCardPayload[],
  top: number = TOP_PER_GROUP,
  comparator: (a: ReviewCardPayload, b: ReviewCardPayload) => number = compareCards,
): SeverityGroup[] {
  const buckets = new Map<Severity, ReviewCardPayload[]>();
  for (const card of cards) {
    const key = normalizeSeverity(card.severity);
    const bucket = buckets.get(key);
    if (bucket) bucket.push(card);
    else buckets.set(key, [card]);
  }
  const groups: SeverityGroup[] = [];
  for (const severity of SEVERITY_ORDER) {
    const bucket = buckets.get(severity);
    if (!bucket || bucket.length === 0) continue;
    const sorted = [...bucket].sort(comparator);
    groups.push({
      severity,
      total: sorted.length,
      top: sorted.slice(0, top),
      rest: sorted.slice(top),
    });
  }
  return groups;
}

export function countByStatus(cards: readonly ReviewCardPayload[]): Record<FindingStatus, number> {
  const counts: Record<FindingStatus, number> = { pending: 0, approved: 0, rejected: 0 };
  for (const card of cards) counts[card.status] += 1;
  return counts;
}

/** "2026-10-14T08:00:00+00:00" -> "2026-10-14 08:00 UTC"; anything unparseable is returned as is. */
export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return "not recorded";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value.slice(0, 40);
  return `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

export function formatCvss(score: number | null | undefined): string {
  return typeof score === "number" ? score.toFixed(1) : "n/a";
}

export function isCveId(value: string | null | undefined): value is string {
  return typeof value === "string" && /^CVE-\d{4}-\d{4,19}$/.test(value);
}

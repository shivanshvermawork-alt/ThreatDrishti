// Risk context (CISA KEV and EPSS) as the panel shows it. Display and order only: which findings exist is
// decided by the backend's matcher and gate. Missing data is stated ("no data"), never turned into 0.

import type { ReviewCardPayload } from "../shared/protocol";
import { compareCards } from "./grouping";

export type SortMode = "risk" | "cvss" | "newest";

export const KEV_EXPLAINER =
  "CISA's Known Exploited Vulnerabilities catalog lists flaws that have been exploited in real attacks.";
export const EPSS_EXPLAINER =
  "EPSS is a statistical estimate of the probability that a flaw will be exploited in the next 30 days; it is an estimate, not a verdict.";

/** Same order as backend/app/risk/lookup.py: KEV first, then EPSS percentile, then CVSS, then CVE id. */
export function riskSortKey(card: ReviewCardPayload): [number, number, number, string] {
  const listed = card.risk?.kev?.status === "listed";
  const percentile = card.risk?.epss?.percentile;
  const cvss = card.cvss_v3_score;
  return [
    listed ? 0 : 1,
    -(typeof percentile === "number" ? percentile : -1),
    -(typeof cvss === "number" ? cvss : -1),
    card.cve_id ?? card.finding_id,
  ];
}

export function compareRisk(a: ReviewCardPayload, b: ReviewCardPayload): number {
  const ka = riskSortKey(a);
  const kb = riskSortKey(b);
  for (let i = 0; i < 3; i += 1) {
    const diff = (ka[i] as number) - (kb[i] as number);
    if (diff !== 0) return diff;
  }
  return (ka[3] as string) < (kb[3] as string) ? -1 : (ka[3] as string) > (kb[3] as string) ? 1 : 0;
}

export function compareNewest(a: ReviewCardPayload, b: ReviewCardPayload): number {
  const ta = a.created_at ?? "";
  const tb = b.created_at ?? "";
  return ta === tb ? compareCards(a, b) : ta < tb ? 1 : -1;
}

export function comparatorFor(mode: SortMode): (a: ReviewCardPayload, b: ReviewCardPayload) => number {
  return mode === "risk" ? compareRisk : mode === "newest" ? compareNewest : compareCards;
}

export function sortCards(cards: readonly ReviewCardPayload[], mode: SortMode): ReviewCardPayload[] {
  return [...cards].sort(comparatorFor(mode));
}

/** True when the card carries at least one real risk signal (KEV listing or an EPSS score). */
export function hasRiskSignal(card: ReviewCardPayload): boolean {
  return card.risk?.kev?.status === "listed" || card.risk?.epss?.status === "scored";
}

/** The few pending findings that matter first: top of the risk order that actually has risk data. */
export function topRisks(cards: readonly ReviewCardPayload[], limit = 3): ReviewCardPayload[] {
  return sortCards(
    cards.filter((c) => c.status === "pending" && hasRiskSignal(c)),
    "risk",
  ).slice(0, limit);
}

export interface RiskBadges {
  kev: { label: string; tone: "alert" | "muted"; text: string };
  epss: { label: string; tone: "alert" | "muted"; percent: number | null; text: string };
}

/** Wording for the badges. Absence of data is never shown as "safe" or "not exploited". */
export function riskBadges(card: ReviewCardPayload): RiskBadges {
  const kev = card.risk?.kev;
  const epss = card.risk?.epss;
  return {
    kev:
      kev?.status === "listed"
        ? {
            label: "Actively exploited (CISA KEV)",
            tone: "alert",
            text: `${kev.text}${kev.ransomware === "Known" ? "; known ransomware use" : ""}`,
          }
        : { label: kev?.status === "not_listed" ? "Not in KEV catalog" : "No KEV data", tone: "muted", text: kev?.text ?? "no KEV data loaded" },
    epss:
      epss?.status === "scored" && typeof epss.percentile === "number"
        ? {
            label: `EPSS ${Math.round(epss.percentile * 100)}th percentile`,
            tone: epss.percentile >= 0.9 ? "alert" : "muted",
            percent: Math.round(epss.percentile * 100),
            text: epss.text,
          }
        : { label: "No EPSS data", tone: "muted", percent: null, text: "no EPSS data" },
  };
}

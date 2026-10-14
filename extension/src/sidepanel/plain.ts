// Plain-language view of a finding. Built ONLY from fields the backend already stored: the NVD
// description, severity and CVSS, the fix guidance derived from the matched range, and the risk
// context. If the language model already wrote an explanation it is used as an extra sentence;
// the verdict, CVSS and fix never come from it.

import type { ReviewCardPayload } from "../shared/protocol";
import { formatCvss, normalizeSeverity } from "./grouping";
import { riskBadges } from "./risk";

const WHY = "\n\nWhy this was flagged:";
const EXPLANATION = "Explanation: ";
// the default sentence the backend writes when the model gave no explanation of its own
const DEFAULT_EXPLANATION = /lists this version inside an affected range\.?$/;

export interface PlainSummary {
  headline: string;
  what: string;
  fix: string;
  risk: string | null;
  caveat: string;
  explanation: string | null;
}

/** The NVD description: the part of the stored description before "Why this was flagged". */
export function nvdText(card: ReviewCardPayload): string {
  const text = card.description ?? "";
  const cut = text.indexOf(WHY);
  return (cut === -1 ? text : text.slice(0, cut)).trim();
}

export function firstSentence(text: string, max = 220): string {
  const clean = text.replace(/\s+/g, " ").trim();
  if (!clean) return "";
  const match = clean.match(/^(.+?[.!?])(\s|$)/);
  const sentence = match?.[1] ?? clean;
  return sentence.length > max ? `${sentence.slice(0, max - 1).trimEnd()}…` : sentence;
}

/** The model's own explanation, when there is one that says more than the default template. */
export function modelExplanation(card: ReviewCardPayload): string | null {
  const text = card.description ?? "";
  const at = text.indexOf(EXPLANATION);
  if (at === -1) return null;
  const body = text.slice(at + EXPLANATION.length).trim();
  if (!body || DEFAULT_EXPLANATION.test(body)) return null;
  return body.length > 400 ? `${body.slice(0, 399).trimEnd()}…` : body;
}

export function fixLine(card: ReviewCardPayload): string {
  const fix = card.fixed_in;
  if (fix?.status === "fixed_in" && fix.version) return `Upgrade to ${fix.version} or later.`;
  if (fix?.status === "no_fix_stated" && fix.version) {
    return `NVD names no fixed version. Use a release newer than ${fix.version} and check the vendor's advisory.`;
  }
  return "No fix is stated in NVD. Check the vendor's advisory.";
}

export function plainSummary(card: ReviewCardPayload): PlainSummary {
  const product = `${card.technology ?? "This software"} ${card.version ?? ""}`.trim();
  const severity = normalizeSeverity(card.severity);
  const score = card.cvss_v3_score === null || card.cvss_v3_score === undefined ? "" : ` (CVSS ${formatCvss(card.cvss_v3_score)})`;
  const cve = card.cve_id ? ` ${card.cve_id}` : "";
  const badges = riskBadges(card);
  const risk = card.risk?.kev?.status === "listed" ? `${badges.kev.label}: ${badges.kev.text}.` : null;
  const description = firstSentence(nvdText(card));
  return {
    headline: `${product} has a known ${severity === "unknown" ? "" : `${severity}-severity `}flaw${cve}${score}.`.replace("  ", " "),
    what: description || "NVD gives no description for this entry.",
    fix: fixLine(card),
    risk,
    caveat: "If this is a Linux package, your distributor may already have patched it without changing the version.",
    explanation: modelExplanation(card),
  };
}

// The plain-language report: findings grouped by program, with a verdict per program and an urgency
// bucket per flaw. Pure functions over what the backend already sent. Nothing here decides WHICH flaws
// exist (the backend's matcher and CVE gate do that); it only groups, counts and words them.
//
// Urgency rule (shown to the reader in the Technical view, and unit-tested):
//   now   the flaw is in CISA's Known Exploited Vulnerabilities catalog (used in real attacks)
//   soon  not listed, but critical or high severity, or EPSS percentile at or above 0.90
//   low   everything else
// "low" does not mean "safe". Missing risk data never moves a flaw into "low" on its own: severity
// still applies.

import type { ReviewCardPayload } from "../shared/protocol";
import { isCveId, normalizeSeverity } from "./grouping";
import { firstSentence, nvdText } from "./plain";
import type { StreamItem } from "./store";

export type Urgency = "now" | "soon" | "low";
export type Verdict = "update_now" | "update" | "no_action";

export const EPSS_SOON_PERCENTILE = 0.9;

export function urgencyOf(card: ReviewCardPayload): Urgency {
  if (card.risk?.kev?.status === "listed") return "now";
  const severity = normalizeSeverity(card.severity);
  const percentile = card.risk?.epss?.percentile;
  if (severity === "critical" || severity === "high") return "soon";
  if (typeof percentile === "number" && percentile >= EPSS_SOON_PERCENTILE) return "soon";
  return "low";
}

export const URGENCY_LABEL: Record<Urgency, string> = {
  now: "Fix now",
  soon: "Fix soon",
  low: "Low risk",
};

const URGENCY_RANK: Record<Urgency, number> = { now: 0, soon: 1, low: 2 };

// ---------------------------------------------------------------------- program categories

const CATEGORY_BY_ID: Array<[RegExp, string]> = [
  [/web[-_ ]?server|reverse[-_ ]?proxy|proxy/i, "Web server"],
  [/cms|blog|wiki|ecommerce|shop/i, "Site platform"],
  [/js[-_ ]?lib|javascript|library|framework/i, "Script library"],
  [/css|ui[-_ ]?fram/i, "Page styles"],
  [/database|db/i, "Database"],
  [/language|runtime/i, "Programming language"],
  [/cdn|waf|security/i, "Network service"],
];

const CATEGORY_BY_NAME: Array<[RegExp, string]> = [
  [/apache|nginx|iis|lighttpd|caddy|tomcat|openresty|litespeed/i, "Web server"],
  [/jquery|react|vue|angular|lodash|moment|underscore|backbone|dojo/i, "Script library"],
  [/bootstrap|tailwind|foundation|bulma/i, "Page styles"],
  [/wordpress|drupal|joomla|magento|shopify|woocommerce/i, "Site platform"],
  [/php|python|node|ruby|java\b/i, "Programming language"],
  [/mysql|postgres|mariadb|mongo|redis|sqlite/i, "Database"],
  [/openssl|openssh/i, "Network service"],
];

/** A short plain label for the kind of software. Falls back to "Software"; never invents a role. */
export function categoryFor(name: string, rawCategory?: string | null): string {
  for (const [pattern, label] of CATEGORY_BY_NAME) if (pattern.test(name)) return label;
  if (rawCategory) for (const [pattern, label] of CATEGORY_BY_ID) if (pattern.test(rawCategory)) return label;
  return "Software";
}

const CATEGORY_BLURB: Record<string, string> = {
  "Web server": "The web server software that sends your pages.",
  "Script library": "A JavaScript library your pages load.",
  "Page styles": "A styling and layout library your pages load.",
  "Site platform": "The platform your site is built on.",
  "Programming language": "The language your site's code runs on.",
  Database: "The database behind your site.",
  "Network service": "A service your site relies on to talk securely.",
};

/** One plain sentence about what kind of software this is. */
export function categoryBlurb(category: string): string {
  return CATEGORY_BLURB[category] ?? "Software your site runs.";
}

/** "Apache HTTP Server" -> "Apache". Only trims well-known trailing words; otherwise unchanged. */
export function shortName(name: string): string {
  return name.replace(/\s+(HTTP\s+Server|HTTPD|Server|Framework|Library)$/i, "").trim() || name;
}

// ---------------------------------------------------------------------- versions

function numericParts(version: string): number[] | null {
  const m = /^v?(\d+(?:\.\d+)*)/i.exec(version.trim());
  if (!m) return null;
  return (m[1] as string).split(".").map((part) => Number(part));
}

/** Compare dotted numeric versions (2.4.9 < 2.4.51). Null when either side is not numeric. */
export function compareDotted(a: string, b: string): number | null {
  const pa = numericParts(a);
  const pb = numericParts(b);
  if (!pa || !pb) return null;
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i += 1) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

export interface SafeFrom {
  /** The version that covers every flaw that states a fix, when they can be compared; else null. */
  version: string | null;
  /** How many of the program's flaws state a fixed version. */
  covered: number;
  total: number;
}

export function safeFrom(cards: readonly ReviewCardPayload[]): SafeFrom {
  const fixes = cards
    .map((c) => (c.fixed_in?.status === "fixed_in" ? c.fixed_in.version : null))
    .filter((v): v is string => typeof v === "string" && v.length > 0);
  let best: string | null = null;
  for (const v of fixes) {
    if (best === null) {
      best = v;
      continue;
    }
    const cmp = compareDotted(v, best);
    if (cmp === null) return { version: null, covered: fixes.length, total: cards.length };
    if (cmp > 0) best = v;
  }
  return { version: best, covered: fixes.length, total: cards.length };
}

// ---------------------------------------------------------------------- programs

export interface ProgramRow {
  key: string;
  name: string; // short display name
  fullName: string;
  version: string | null;
  category: string;
  verdict: Verdict;
  safeFrom: SafeFrom;
  flaws: number;
  now: number;
  soon: number;
  low: number;
  note: string; // the grey line under the name
  /** Flaws, most urgent first: KEV, then urgency, then CVSS, then CVE id. */
  cards: ReviewCardPayload[];
}

export interface DetectedProgram {
  name: string;
  version: string | null;
  category?: string | null;
}

export interface ReportModel {
  programs: ProgramRow[];
  needUpdate: number;
  total: number;
  flaws: number;
  now: number;
  soon: number;
  low: number;
  headline: string;
  lede: string;
}

function programKey(name: string, version: string | null): string {
  return `${name.trim().toLowerCase()}|${(version ?? "").trim()}`;
}

export function compareFlaws(a: ReviewCardPayload, b: ReviewCardPayload): number {
  const ua = URGENCY_RANK[urgencyOf(a)];
  const ub = URGENCY_RANK[urgencyOf(b)];
  if (ua !== ub) return ua - ub;
  const sa = a.cvss_v3_score ?? -1;
  const sb = b.cvss_v3_score ?? -1;
  if (sa !== sb) return sb - sa;
  return (a.cve_id ?? a.finding_id).localeCompare(b.cve_id ?? b.finding_id);
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

function programNote(category: string, flaws: number, now: number, low: number): string {
  if (flaws === 0) return `${category}, no known flaws matched this version`;
  const parts = [category, plural(flaws, "flaw")];
  if (now > 0) parts.push(`${now} used in attacks`);
  else if (flaws >= 4 && low / flaws >= 0.75) parts.push("mostly low risk");
  return parts.join(", ");
}

/**
 * Build the report from review cards plus the programs the fingerprint step saw. Rejected cards ("Not
 * relevant") are left out: the reader removed them. Cards still waiting for a decision are counted.
 */
export function buildReport(
  cards: readonly ReviewCardPayload[],
  detected: readonly DetectedProgram[] = [],
): ReportModel {
  const live = cards.filter((c) => c.status !== "rejected");
  const byKey = new Map<string, ReviewCardPayload[]>();
  const labels = new Map<string, { name: string; version: string | null }>();
  for (const card of live) {
    const name = (card.technology ?? "Unknown software").trim() || "Unknown software";
    const key = programKey(name, card.version);
    byKey.set(key, [...(byKey.get(key) ?? []), card]);
    if (!labels.has(key)) labels.set(key, { name, version: card.version ?? null });
  }
  const rawCategory = new Map<string, string | null | undefined>();
  for (const d of detected) {
    const key = programKey(d.name, d.version);
    rawCategory.set(key, d.category);
    if (!byKey.has(key)) {
      // the same program may be listed under a name that already has findings (a different spelling
      // of the version, say); only add programs that have no flaws at all
      const sameName = [...byKey.keys()].some((k) => k.startsWith(`${d.name.trim().toLowerCase()}|`));
      if (!sameName) {
        byKey.set(key, []);
        labels.set(key, { name: d.name.trim(), version: d.version });
      }
    }
  }

  const programs: ProgramRow[] = [];
  for (const [key, list] of byKey) {
    const label = labels.get(key) as { name: string; version: string | null };
    const sorted = [...list].sort(compareFlaws);
    const counts = { now: 0, soon: 0, low: 0 };
    for (const c of sorted) counts[urgencyOf(c)] += 1;
    const category = categoryFor(label.name, rawCategory.get(key));
    const noVersion = !label.version;
    const verdict: Verdict = sorted.length === 0 ? "no_action" : counts.now > 0 ? "update_now" : "update";
    programs.push({
      key,
      name: shortName(label.name),
      fullName: label.name,
      version: label.version,
      category,
      verdict,
      safeFrom: safeFrom(sorted),
      flaws: sorted.length,
      ...counts,
      note: noVersion && sorted.length === 0 ? `${category}, version not shown so there is nothing to check` : programNote(category, sorted.length, counts.now, counts.low),
      cards: sorted,
    });
  }
  const verdictRank: Record<Verdict, number> = { update_now: 0, update: 1, no_action: 2 };
  programs.sort(
    (a, b) =>
      verdictRank[a.verdict] - verdictRank[b.verdict] ||
      b.now - a.now ||
      b.flaws - a.flaws ||
      a.name.localeCompare(b.name),
  );

  const needUpdate = programs.filter((p) => p.verdict !== "no_action").length;
  const totals = programs.reduce(
    (acc, p) => ({ flaws: acc.flaws + p.flaws, now: acc.now + p.now, soon: acc.soon + p.soon, low: acc.low + p.low }),
    { flaws: 0, now: 0, soon: 0, low: 0 },
  );
  return { programs, needUpdate, total: programs.length, ...totals, ...headlineFor(programs, needUpdate, totals.now) };
}

function headlineFor(programs: ProgramRow[], needUpdate: number, now: number): { headline: string; lede: string } {
  if (programs.length === 0) {
    return { headline: "Nothing to report yet", lede: "Open your site and check it. The report appears here." };
  }
  if (needUpdate === 0) {
    return {
      headline: `No updates needed for ${plural(programs.length, "program")}`,
      lede: "No known flaws matched the versions we could see. That is not a guarantee: versions a site hides can't be checked.",
    };
  }
  const headline = `${needUpdate} of ${programs.length} ${programs.length === 1 ? "program needs" : "programs need"} updating`;
  const first = programs[0] as ProgramRow;
  if (now > 0) {
    return {
      headline,
      lede: `${plural(now, "flaw is", "flaws are")} being used in real attacks right now. Start with ${first.name}.`,
    };
  }
  return { headline, lede: `None of the flaws found is known to be used in attacks right now. Start with ${first.name}.` };
}

// ---------------------------------------------------------------------- read what was detected

/** Programs from the latest fingerprint result in the stream. Untrusted data: only strings are kept. */
export function detectedFromStream(stream: readonly StreamItem[]): DetectedProgram[] {
  for (let i = stream.length - 1; i >= 0; i -= 1) {
    const item = stream[i] as StreamItem;
    if (item.kind !== "tool_result" || item.title !== "fingerprint_technologies" || item.status !== "ok") continue;
    const result = item.detail as { technologies?: unknown } | undefined;
    const list = Array.isArray(result?.technologies) ? (result?.technologies as unknown[]) : [];
    const out: DetectedProgram[] = [];
    for (const raw of list) {
      if (typeof raw !== "object" || raw === null) continue;
      const t = raw as Record<string, unknown>;
      if (typeof t["name"] !== "string" || !t["name"]) continue;
      out.push({
        name: t["name"].slice(0, 80),
        version: typeof t["version"] === "string" && t["version"] ? t["version"].slice(0, 40) : null,
        category: typeof t["category"] === "string" ? t["category"] : null,
      });
    }
    return out;
  }
  return [];
}

// ---------------------------------------------------------------------- flaw wording

export interface FlawText {
  title: string; // the NVD's first sentence, shortened; never rewritten
  cve: string | null;
  severityText: string;
}

export function flawText(card: ReviewCardPayload): FlawText {
  const sentence = firstSentence(nvdText(card), 150);
  const cve = isCveId(card.cve_id) ? card.cve_id : null;
  return {
    title: sentence || card.title || "Known flaw",
    cve,
    severityText: typeof card.cvss_v3_score === "number" ? `Severity ${card.cvss_v3_score.toFixed(1)} of 10` : "Severity not scored",
  };
}

// ---------------------------------------------------------------------- copyable summary

/** Plain-text summary for "Copy summary". States how many flaws the reader has not reviewed yet. */
export function summaryText(site: string | null, model: ReportModel, when: Date, pending: number): string {
  const lines: string[] = [];
  lines.push(`ThreatDrishti report${site ? ` for ${site}` : ""}`);
  lines.push(`Checked ${when.toISOString().slice(0, 16).replace("T", " ")} UTC`);
  lines.push("");
  lines.push(model.headline);
  lines.push(model.lede);
  lines.push("");
  lines.push(`Flaws: ${model.flaws} (${model.now} fix now, ${model.soon} fix soon, ${model.low} low risk)`);
  for (const p of model.programs) {
    const found = p.version ? p.version : "version hidden";
    const safe = p.safeFrom.version ? `, safe from ${p.safeFrom.version}` : "";
    const verdict = p.verdict === "update_now" ? "UPDATE NOW" : p.verdict === "update" ? "Update" : "No action";
    lines.push(`- ${p.name} ${found}${safe}: ${verdict}. ${p.note}.`);
  }
  if (pending > 0) {
    lines.push("");
    lines.push(`${plural(pending, "flaw")} not yet reviewed by a person.`);
  }
  lines.push("");
  lines.push("Flaws come from NIST's vulnerability database, matched by code. Used-in-attacks means CISA's KEV catalog.");
  return lines.join("\n");
}

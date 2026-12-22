// Which screen the panel shows, the four scanning steps, and the tampering tile. Pure functions of
// AppState and a few flags, so the rules can be tested without a DOM.

import { detectedFromStream } from "./report";
import { hostFromUrl, type AppState } from "./store";
import type { ReviewCardPayload } from "../shared/protocol";

export type Screen = "connect" | "add" | "scanning" | "report" | "issue" | "settings";

export interface ScreenInput {
  paired: boolean;
  scopeCount: number;
  running: boolean;
  hasFindings: boolean;
  /** The reader pressed "Not now" on the add-site screen. */
  skippedAdd: boolean;
  /** A screen the reader opened on purpose (Settings, or one program's details). */
  override: "settings" | "issue" | null;
}

export function screenFor(input: ScreenInput): Screen {
  if (input.override === "settings") return "settings";
  if (!input.paired) return "connect";
  if (input.override === "issue" && input.hasFindings) return "issue";
  if (input.scopeCount === 0 && !input.skippedAdd) return "add";
  if (input.running) return "scanning";
  return "report";
}

// ---------------------------------------------------------------------- scanning steps

export type StepStatus = "done" | "active" | "todo";

export interface ScanStep {
  id: "read" | "find" | "lookup" | "verify";
  title: string;
  /** What to say under the title. Always built from data we hold, never invented. */
  detail: string;
  status: StepStatus;
}

const STEP_TEXT: Record<ScanStep["id"], { title: string; todo: string; active: string }> = {
  read: {
    title: "Read the page you opened",
    todo: "Headers, scripts and page code.",
    active: "Waiting for the page. Reload the site's tab if nothing happens.",
  },
  find: {
    title: "Find the software and versions",
    todo: "Which programs the site runs, and which version of each.",
    active: "Working out what the site runs.",
  },
  lookup: {
    title: "Look up known flaws",
    todo: "Matching each version against NIST's vulnerability database.",
    active: "Matching each version against NIST's vulnerability database.",
  },
  verify: {
    title: "Double-check every result",
    todo: "Anything the AI can't back up with the database is removed.",
    active: "Removing anything the AI can't back up with the database.",
  },
};

function programList(state: AppState): string {
  const programs = detectedFromStream(state.stream);
  if (programs.length === 0) return "No software recognised.";
  const shown = programs
    .slice(0, 4)
    .map((p) => (p.version ? `${p.name} ${p.version}` : `${p.name} (version hidden)`));
  const extra = programs.length > 4 ? `, and ${programs.length - 4} more` : "";
  return `${shown.join(", ")}${extra}.`;
}

export function scanSteps(state: AppState): ScanStep[] {
  const results = state.stream.filter((i) => i.kind === "tool_result");
  const sawPage =
    state.stream.some((i) => i.kind === "telemetry" || i.kind === "tool_call") || results.length > 0 || state.run.state !== "idle";
  const sawFingerprint = results.some((i) => i.title === "fingerprint_technologies");
  const sawLookup = results.some((i) => i.title === "nvd_cve_search") || state.run.state === "finished";
  const finished = state.run.state === "finished";
  const done: Record<ScanStep["id"], boolean> = { read: sawPage, find: sawFingerprint || finished, lookup: sawLookup, verify: finished };
  // a step cannot be done while an earlier one is not
  const order: ScanStep["id"][] = ["read", "find", "lookup", "verify"];
  let blocked = false;
  const steps: ScanStep[] = [];
  let activeAssigned = false;
  for (const id of order) {
    const isDone = !blocked && done[id];
    if (!isDone) blocked = true;
    const text = STEP_TEXT[id];
    const status: StepStatus = isDone ? "done" : activeAssigned ? "todo" : "active";
    if (status === "active") activeAssigned = true;
    const detail =
      status === "done"
        ? id === "find"
          ? `Done. ${programList(state)}`
          : id === "read"
            ? "Done. Headers, scripts and page code."
            : "Done."
        : status === "active"
          ? text.active
          : text.todo;
    steps.push({ id, title: text.title, detail, status });
  }
  return steps;
}

export function scanProgress(steps: readonly ScanStep[]): { done: number; total: number } {
  return { done: steps.filter((s) => s.status === "done").length, total: steps.length };
}

// ---------------------------------------------------------------------- tampering tile

export interface TamperTile {
  tone: "good" | "warn" | "bad";
  title: string;
  text: string;
}

/**
 * The tampering tile reports only what the backend measured. `injection_flags` is the number of
 * injection-scanner hits on this page; when the field is missing (an older backend) no tile is shown
 * rather than a reassuring one. The scanner is a heuristic and misses some phrasings, so the wording
 * never says "no attack happened", and the safeguards that do not depend on it are named instead.
 */
export function tamperTile(flags: number | null, incomplete: boolean, guardRemovals = 0): TamperTile | null {
  if (incomplete) {
    return {
      tone: "bad",
      title: "Check this report before you rely on it",
      text: "The final cross-check found results that do not line up with the database. The report may be missing flaws.",
    };
  }
  if (flags === null) return null;
  const filtered =
    guardRemovals > 0
      ? ` ${guardRemovals === 1 ? "1 sentence" : `${guardRemovals} sentences`} in the AI's notes copied the page or gave a verdict, so ${guardRemovals === 1 ? "it was" : "they were"} removed.`
      : "";
  const safeguards = "The AI's tools are read-only, and every flaw above was matched by code against NIST's vulnerability database.";
  if (flags === 0 && guardRemovals === 0) {
    return { tone: "good", title: "Tampering check passed", text: `No hidden instructions aimed at the AI were detected on this page. ${safeguards}` };
  }
  if (flags === 0) {
    return { tone: "warn", title: "Part of the AI's notes was removed", text: `No hidden instructions were detected, but the safety filter changed the AI's notes.${filtered} ${safeguards}` };
  }
  return {
    tone: "warn",
    title: `${flags === 1 ? "1 hidden instruction" : `${flags} hidden instructions`} found on this page`,
    text: `The page contained text aimed at the AI. It was treated as page content, not as commands.${filtered} ${safeguards}`,
  };
}

// ---------------------------------------------------------------------- small helpers

export function checkedAtText(when: Date | null, now: Date): string {
  if (!when) return "Not checked yet";
  const sameDay = when.toDateString() === now.toDateString();
  const hh = String(when.getHours()).padStart(2, "0");
  const mm = String(when.getMinutes()).padStart(2, "0");
  return sameDay ? `Checked today at ${hh}:${mm}` : `Checked ${when.toLocaleDateString([], { day: "numeric", month: "short" })} at ${hh}:${mm}`;
}

/**
 * Only the cards that belong to the site being reported on. The app keeps every saved finding of the
 * project, so without this a report for one site would list the flaws saved from earlier sites.
 * With no live target yet (right after the panel opens) the newest saved site is used. A card with
 * no address is always kept.
 */
export function cardsForSite(
  cards: readonly ReviewCardPayload[],
  target: string | null,
): ReviewCardPayload[] {
  const site = target ?? newestHost(cards);
  if (!site) return [...cards];
  return cards.filter((card) => {
    const host = hostFromUrl(card.target_url);
    return host === null || host === site;
  });
}

function newestHost(cards: readonly ReviewCardPayload[]): string | null {
  let best: { host: string; at: number } | null = null;
  for (const card of cards) {
    const host = hostFromUrl(card.target_url);
    const at = Date.parse(card.created_at ?? "");
    if (host === null || Number.isNaN(at)) continue;
    if (best === null || at > best.at) best = { host, at };
  }
  return best?.host ?? null;
}

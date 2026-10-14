// Small pure helpers for the toolbar badge, the summary strip, keyboard shortcuts and the safety list.

import type { ReviewCardPayload } from "../shared/protocol";
import { SEVERITY_ORDER, normalizeSeverity, type Severity } from "./grouping";

// ---------------------------------------------------------------------- toolbar badge

export interface Badge {
  text: string;
  color: string;
  title: string;
}

/** Pending findings count, or a distinct HALTED state. The colours pass contrast on their text. */
export function badgeFor(pending: number, halted: boolean): Badge {
  if (halted) {
    return { text: "OFF", color: "#b42318", title: "ThreatDrishtiAI: HALTED (kill switch pressed)" };
  }
  if (pending > 0) {
    return {
      text: pending > 99 ? "99+" : String(pending),
      color: "#1d4ed8",
      title: `ThreatDrishtiAI: ${pending} finding${pending === 1 ? "" : "s"} waiting for your decision`,
    };
  }
  return { text: "", color: "#1d4ed8", title: "ThreatDrishtiAI" };
}

// ---------------------------------------------------------------------- summary strip

export const SEVERITY_ICON: Record<Severity, string> = {
  critical: "◆", // diamond
  high: "▲", // triangle
  medium: "■", // square
  low: "●", // circle
  unknown: "?",
};

export interface SummaryStrip {
  site: string;
  rounds: string;
  confidence: string;
  findings: Array<{ severity: Severity; icon: string; label: string; count: number }>;
  total: number;
  killSwitch: { armed: boolean; text: string };
}

export function summaryStrip(input: {
  host: string | null;
  round: number;
  maxRounds: number;
  confidence: number | null;
  cards: readonly ReviewCardPayload[];
  halted: boolean;
}): SummaryStrip {
  const counts = new Map<Severity, number>();
  for (const card of input.cards) {
    const severity = normalizeSeverity(card.severity);
    counts.set(severity, (counts.get(severity) ?? 0) + 1);
  }
  return {
    site: input.host ?? "no site yet",
    rounds: `${Math.min(input.round, input.maxRounds)}/${input.maxRounds}`,
    confidence: input.confidence === null ? "no score yet" : `${Math.round(input.confidence * 100)}%`,
    findings: SEVERITY_ORDER.filter((s) => (counts.get(s) ?? 0) > 0).map((severity) => ({
      severity,
      icon: SEVERITY_ICON[severity],
      label: severity,
      count: counts.get(severity) ?? 0,
    })),
    total: input.cards.length,
    killSwitch: input.halted
      ? { armed: false, text: "Kill switch pressed: HALTED" }
      : { armed: true, text: "Kill switch armed" },
  };
}

// ---------------------------------------------------------------------- keyboard shortcuts

export type ShortcutAction = "next" | "previous" | "approve" | "reject" | "help" | null;

export interface KeyInfo {
  key: string;
  ctrl: boolean;
  alt: boolean;
  meta: boolean;
  repeat: boolean;
  targetTag: string; // tagName of the focused element, upper case
  editable: boolean; // contenteditable
}

/** Shortcuts only work on the Review tab, never while typing, never with modifiers, never held down. */
export function shortcutAction(event: KeyInfo, activeTab: string): ShortcutAction {
  if (event.ctrl || event.alt || event.meta || event.repeat || event.editable) return null;
  if (["INPUT", "TEXTAREA", "SELECT"].includes(event.targetTag)) return null;
  const key = event.key.toLowerCase();
  if (key === "?") return "help";
  if (activeTab !== "review") return null;
  if (key === "j" || key === "arrowdown") return "next";
  if (key === "k" || key === "arrowup") return "previous";
  if (key === "a") return "approve";
  if (key === "r") return "reject";
  return null;
}

/** Index of the next card to focus, wrapping at the ends; -1 when there are none. */
export function stepFocus(current: number, count: number, direction: 1 | -1): number {
  if (count <= 0) return -1;
  if (current < 0) return direction === 1 ? 0 : count - 1;
  return (current + direction + count) % count;
}

// ---------------------------------------------------------------------- safety list

export interface SafetyItem {
  id: string;
  label: string;
  ok: boolean;
  detail: string; // one line of explanation
}

/** Live status of the guards. Read-only: there is deliberately no way to switch one off. */
export function safetyItems(input: {
  tools: readonly string[];
  scopeCount: number;
  pending: number;
  halted: boolean;
}): SafetyItem[] {
  return [
    {
      id: "readonly",
      label: `Read-only tools only (${input.tools.length || 4})`,
      ok: true,
      detail: "The agent can only look things up in local NVD data, certificate logs and third-party indexes; it cannot touch the site.",
    },
    {
      id: "scope",
      label: input.scopeCount > 0 ? `Scope-enforced (${input.scopeCount} site${input.scopeCount === 1 ? "" : "s"})` : "Scope-enforced (nothing in scope: nothing is captured)",
      ok: true,
      detail: "Only sites you add are captured, and the backend checks every message and tool call against that list.",
    },
    {
      id: "human",
      label: `Human approval required (${input.pending} waiting)`,
      ok: true,
      detail: "A finding is only reported or exported after you approve it.",
    },
    {
      id: "kill",
      label: input.halted ? "Kill switch pressed: HALTED" : "Kill switch armed",
      ok: !input.halted,
      detail: "The red button stops capture and the connection at once and stays stopped until you re-arm it.",
    },
  ];
}

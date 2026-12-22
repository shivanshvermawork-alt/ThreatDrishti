// Side-panel state and the pure reducer that turns server messages into it. No DOM, no Chrome.

import type { HaltState } from "../shared/killswitch";
import type {
  AgentStatusPayload,
  AgentThoughtPayload,
  Envelope,
  ErrorPayload,
  HelloAckPayload,
  ReviewCardPayload,
  RoundSummaryPayload,
  ToolCallPayload,
  ToolResultPayload,
} from "../shared/protocol";

export type ConnStatus = "connecting" | "connected" | "disconnected" | "unauthorized" | "halted";

export type StreamKind =
  | "thought"
  | "system"
  | "tool_call"
  | "tool_result"
  | "telemetry"
  | "error"
  | "note";

export interface StreamItem {
  id: number;
  kind: StreamKind;
  at: string;
  round?: number;
  title: string;
  text?: string;
  status?: string;
  detail?: unknown;
  callId?: string;
}

export interface ConfidencePoint {
  round: number;
  value: number | null;
  openHypotheses: number;
}

export interface RunState {
  state: "idle" | "running" | "finished";
  round: number;
  maxRounds: number;
  threshold: number;
  confidence: ConfidencePoint[];
  toolCalls: number;
  url: string | null;
  stopReason: string | null;
  findings: number;
  /** The completeness check failed: findings do not cover every matched CVE. */
  incomplete: boolean;
  /** Injection-scanner hits on the page, as the backend counted them. Null when it did not say. */
  injectionFlags: number | null;
  /** Sentences the output guard removed from the AI's notes (0 when none or not reported). */
  guardRemovals: number;
  /** When the run finished (the server's timestamp). */
  finishedAt: string | null;
}

export interface SessionInfo {
  sessionId: string;
  projectId: string;
  serverVersion: string;
  tools: string[];
}

export interface AppState {
  conn: { status: ConnStatus; detail: string };
  session: SessionInfo | null;
  halted: HaltState;
  target: string | null;
  run: RunState;
  stream: StreamItem[];
  cards: Record<string, ReviewCardPayload>;
  cardOrder: string[];
  busy: string[]; // finding ids with a decision in flight
  nextId: number;
}

export const MAX_STREAM_ITEMS = 400;
export const DEFAULT_MAX_ROUNDS = 5;
export const DEFAULT_THRESHOLD = 0.8;

export const IDLE_RUN: RunState = {
  state: "idle",
  round: 0,
  maxRounds: DEFAULT_MAX_ROUNDS,
  threshold: DEFAULT_THRESHOLD,
  confidence: [],
  toolCalls: 0,
  url: null,
  stopReason: null,
  findings: 0,
  incomplete: false,
  injectionFlags: null,
  guardRemovals: 0,
  finishedAt: null,
};

export function initialState(): AppState {
  return {
    conn: { status: "connecting", detail: "Starting up..." },
    session: null,
    halted: { halted: false, at: null, reason: null },
    target: null,
    run: { ...IDLE_RUN, confidence: [] },
    stream: [],
    cards: {},
    cardOrder: [],
    busy: [],
    nextId: 1,
  };
}

// ---------------------------------------------------------------------- helpers

export function hostFromUrl(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).host || null;
  } catch {
    return null;
  }
}

export function pushItem(state: AppState, item: Omit<StreamItem, "id" | "at"> & { at?: string }): AppState {
  const next: StreamItem = { ...item, id: state.nextId, at: item.at ?? new Date().toISOString() };
  const stream = [...state.stream, next];
  return {
    ...state,
    nextId: state.nextId + 1,
    stream: stream.length > MAX_STREAM_ITEMS ? stream.slice(stream.length - MAX_STREAM_ITEMS) : stream,
  };
}

export function upsertCard(state: AppState, card: ReviewCardPayload): AppState {
  const known = card.finding_id in state.cards;
  return {
    ...state,
    cards: { ...state.cards, [card.finding_id]: card },
    cardOrder: known ? state.cardOrder : [...state.cardOrder, card.finding_id],
    busy: state.busy.filter((id) => id !== card.finding_id),
  };
}

export function cardList(state: AppState): ReviewCardPayload[] {
  return state.cardOrder.map((id) => state.cards[id]).filter((c): c is ReviewCardPayload => !!c);
}

function summariseResult(tool: string, result: Record<string, unknown>): string {
  const n = (value: unknown): number => (Array.isArray(value) ? value.length : 0);
  switch (tool) {
    case "fingerprint_technologies": {
      const techs = (result["technologies"] as Array<Record<string, unknown>> | undefined) ?? [];
      const named = techs
        .slice(0, 4)
        .map((t) => `${String(t["name"])}${t["version"] ? ` ${String(t["version"])}` : ""}`);
      return techs.length ? `${techs.length} technology(ies): ${named.join(", ")}` : "no technology recognised";
    }
    case "nvd_cve_search":
      return `${String(result["lookup_status"] ?? "?")}: ${String(result["total_matches"] ?? 0)} CVE(s) matched by version range`;
    case "crt_sh_lookup":
      return `${n(result["subdomains"])} in-scope name(s), ${String(result["out_of_scope_count"] ?? 0)} out of scope`;
    case "exposure_lookup":
      return result["indexed"]
        ? `indexed: ${n(result["ports"])} port(s) (third-party data)`
        : "not indexed by the provider";
    default:
      return String(result["message"] ?? result["status"] ?? "done");
  }
}

// ---------------------------------------------------------------------- reducer

/** Apply one server message. Unknown or malformed payloads are ignored, never thrown on. */
export function applyEnvelope(state: AppState, envelope: Envelope): AppState {
  const at = envelope.timestamp;
  switch (envelope.type) {
    case "hello_ack": {
      const p = envelope.payload as unknown as HelloAckPayload;
      return {
        ...state,
        session: {
          sessionId: p.session_id,
          projectId: p.project_id,
          serverVersion: p.server_version,
          tools: p.tools ?? [],
        },
      };
    }
    case "agent_status": {
      const p = envelope.payload as unknown as AgentStatusPayload;
      if (p.state === "started") {
        const run: RunState = {
          ...IDLE_RUN,
          confidence: [],
          state: "running",
          maxRounds: p.max_rounds ?? DEFAULT_MAX_ROUNDS,
          url: p.url ?? null,
        };
        return pushItem(
          { ...state, run, target: hostFromUrl(p.url) ?? state.target },
          { kind: "system", at, title: "Agent started", text: p.url ?? undefined },
        );
      }
      const run: RunState = {
        ...state.run,
        state: "finished",
        stopReason: p.stop_reason ?? null,
        findings: p.findings ?? state.run.findings,
        incomplete: p.incomplete === true,
        injectionFlags: typeof p.injection_flags === "number" && p.injection_flags >= 0 ? Math.floor(p.injection_flags) : null,
        guardRemovals: typeof p.guard_removals === "number" && p.guard_removals > 0 ? Math.floor(p.guard_removals) : 0,
        finishedAt: at,
        round: p.rounds ?? state.run.round,
        toolCalls: p.tool_calls ?? state.run.toolCalls,
      };
      const open = p.unresolved?.length ? ` Unresolved: ${p.unresolved.join(", ")}.` : "";
      return pushItem(
        { ...state, run },
        {
          kind: "system",
          at,
          title: "Agent finished",
          text: `${p.stop_reason ?? "done"}: ${p.findings ?? 0} finding(s) for review, ${p.rejected_candidates ?? 0} candidate CVE id(s) rejected by the gate.${open}${p.incomplete ? " INCOMPLETE: the findings do not cover every CVE the matcher returned; see the audit log." : ""}`,
        },
      );
    }
    case "round_summary": {
      const p = envelope.payload as unknown as RoundSummaryPayload;
      const point = { round: p.round, value: p.confidence, openHypotheses: p.open_hypotheses };
      const confidence = [...state.run.confidence.filter((c) => c.round !== p.round), point];
      return {
        ...state,
        run: {
          ...state.run,
          state: state.run.state === "finished" ? "finished" : "running",
          round: Math.max(state.run.round, p.round),
          maxRounds: p.max_rounds || state.run.maxRounds,
          threshold: p.stop_threshold ?? state.run.threshold,
          toolCalls: p.tool_calls_used ?? state.run.toolCalls,
          confidence,
        },
      };
    }
    case "agent_thought": {
      const p = envelope.payload as unknown as AgentThoughtPayload;
      const system = p.text.startsWith("[system]");
      // The closing "Run finished" line repeats what the agent_status message already says.
      if (system && p.text.startsWith("[system] Run finished")) return state;
      return pushItem(
        { ...state, run: { ...state.run, round: Math.max(state.run.round, p.round) } },
        {
          kind: system ? "system" : "thought",
          at,
          round: p.round,
          title: system ? "System" : `Thought, round ${p.round}`,
          text: system ? p.text.replace(/^\[system\]\s*/, "") : p.text,
        },
      );
    }
    case "tool_call": {
      const p = envelope.payload as unknown as ToolCallPayload;
      return pushItem(state, {
        kind: "tool_call",
        at,
        round: p.round,
        title: p.tool,
        callId: p.call_id,
        detail: p.arguments,
      });
    }
    case "tool_result": {
      const p = envelope.payload as unknown as ToolResultPayload;
      return pushItem(state, {
        kind: "tool_result",
        at,
        title: p.tool,
        status: p.status,
        callId: p.call_id,
        text: p.status === "ok" ? summariseResult(p.tool, p.result ?? {}) : String(p.result?.["message"] ?? p.result?.["reason"] ?? p.status),
        detail: p.result,
      });
    }
    case "review_card":
      return upsertCard(state, envelope.payload as unknown as ReviewCardPayload);
    case "error": {
      const p = envelope.payload as unknown as ErrorPayload;
      return pushItem(
        { ...state, busy: [] },
        { kind: "error", at, title: `Server error: ${p.code}`, text: p.message },
      );
    }
    case "halt_ack":
      return pushItem(state, { kind: "system", at, title: "Backend halted the agent" });
    default:
      return state; // heartbeat, telemetry_ack and anything unknown
  }
}

export function markBusy(state: AppState, findingId: string): AppState {
  return state.busy.includes(findingId) ? state : { ...state, busy: [...state.busy, findingId] };
}

/** The kill switch was pressed: stop showing a running agent and forget live telemetry-driven state. */
export function applyHalt(state: AppState, halted: HaltState): AppState {
  const base: AppState = {
    ...state,
    halted,
    busy: [],
    conn: halted.halted
      ? { status: "halted", detail: "Kill switch pressed" }
      : { status: "disconnected", detail: "Re-armed; reconnecting" },
    run: state.run.state === "running" ? { ...state.run, state: "finished", stopReason: "halted" } : state.run,
  };
  return halted.halted
    ? pushItem(base, { kind: "system", title: "HALTED", text: "Kill switch pressed: connection closed, capture stopped, live telemetry cleared." })
    : pushItem(base, { kind: "system", title: "Re-armed", text: "Capture and the connection are allowed again." });
}

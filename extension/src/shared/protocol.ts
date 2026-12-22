// Wire protocol shared by the side panel and the rest of the extension.
// Mirrors docs/SPEC.md section 3 and backend/app/schemas.py. Keep them in sync.

export const PROTOCOL_VERSION = 1;
export const SUBPROTOCOL = "threatdrishti.v1";
export const BEARER_PREFIX = "bearer.";

export type MessageType =
  | "hello"
  | "hello_ack"
  | "telemetry"
  | "telemetry_ack"
  | "agent_thought"
  | "agent_status"
  | "round_summary"
  | "tool_call"
  | "tool_result"
  | "review_card"
  | "review_decision"
  | "halt"
  | "halt_ack"
  | "error"
  | "heartbeat";

export interface Envelope<P = Record<string, unknown>> {
  type: MessageType;
  session_id: string;
  seq: number;
  timestamp: string;
  payload: P;
}

export interface HelloAckPayload {
  server_version: string;
  protocol_version: number;
  session_id: string;
  project_id: string;
  heartbeat_interval_s: number;
  idle_timeout_s: number;
  server_time: string;
  tools: string[];
}

export interface ErrorPayload {
  code: string;
  message: string;
  ref_seq?: number | null;
  details?: Array<{ loc: string[]; msg: string; type: string }> | null;
}

export interface SessionResponse {
  token: string;
  token_type: "bearer";
  session_id: string;
  project_id: string;
  expires_at: string;
  ttl_seconds: number;
}

export interface AgentThoughtPayload {
  round: number;
  text: string;
}

export interface AgentStatusPayload {
  state: "started" | "finished";
  url?: string;
  max_rounds?: number;
  provider?: string;
  status?: string;
  stop_reason?: string;
  rounds?: number;
  tool_calls?: number;
  findings?: number;
  rejected_candidates?: number;
  /** How many times the injection scanner flagged text from the inspected page. Absent on older backends. */
  injection_flags?: number;
  /** Sentences the backend's output guard removed from the AI's notes. */
  guard_removals?: number;
  unresolved?: string[];
  /** True when findings do not cover every CVE the matcher returned (a system fault, never the model). */
  incomplete?: boolean;
}

export interface RoundSummaryPayload {
  round: number;
  max_rounds: number;
  confidence: number | null;
  open_hypotheses: number;
  tool_calls_used: number;
  stop_threshold: number;
}

export interface ToolCallPayload {
  call_id: string;
  round: number;
  tool: string;
  arguments: Record<string, unknown>;
}

export interface ToolResultPayload {
  call_id: string;
  tool: string;
  status: "ok" | "error" | "refused";
  result: Record<string, unknown>;
  duplicate?: boolean;
}

export interface MatchedRule {
  criteria: string;
  kind: string;
  rule_id: number | null;
  checks: Array<{ bound: string; limit: string; satisfied: boolean | null }>;
  summary: string;
}

export type FindingStatus = "pending" | "approved" | "rejected";

export interface ReviewCardPayload {
  finding_id: string;
  title: string;
  severity: string;
  cve_id: string | null;
  cvss_v3_score: number | null;
  cvss_v3_vector?: string | null;
  confidence: number;
  confidence_breakdown: Record<string, unknown>;
  evidence: Array<Record<string, unknown>>;
  description: string;
  technology: string | null;
  version: string | null;
  below_threshold: boolean;
  status: FindingStatus;
  matched_rule: MatchedRule | null;
  nvd_data_as_of: string | null;
  cve_published?: string | null;
  target_url: string | null;
  fixed_in?: { status: "fixed_in" | "no_fix_stated" | "unknown"; version: string | null; text: string };
  range_bar?: import("../sidepanel/rangebar").RangeBarData | null;
  distro_caveat?: string;
  risk?: {
    kev: {
      status: "listed" | "not_listed" | "no_data";
      text: string;
      date_added?: string | null;
      due_date?: string | null;
      ransomware?: string;
      catalog_as_of?: string | null;
    };
    epss: {
      status: "scored" | "no_data";
      text: string;
      score?: number;
      percentile?: number;
      score_date?: string | null;
    };
  };
  risk_explainers?: { kev: string; epss: string };
  created_at?: string | null;
  reviewed_at?: string | null;
  reviewer_note?: string | null;
}

/** Narrow an unknown JSON value to an Envelope, or return null. Never throws. */
export function parseEnvelope(raw: string): Envelope | null {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof data !== "object" || data === null) return null;
  const e = data as Record<string, unknown>;
  if (
    typeof e.type !== "string" ||
    typeof e.session_id !== "string" ||
    typeof e.seq !== "number" ||
    typeof e.timestamp !== "string" ||
    typeof e.payload !== "object" ||
    e.payload === null
  ) {
    return null;
  }
  return data as Envelope;
}

// Messages between extension contexts (service worker <-> side panel), via chrome.runtime.
export type RuntimeMessage =
  | { type: "td.telemetry"; telemetry: unknown }
  | { type: "td.getBuffered" }
  | { type: "td.state" };

// Wire protocol shared by the side panel and (later) other extension parts.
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
  | "tool_call"
  | "tool_result"
  | "review_card"
  | "review_decision"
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

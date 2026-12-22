// WebSocket client for /ws/react-stream.
//
// WHY THIS LIVES IN THE SIDE PANEL AND NOT IN THE SERVICE WORKER:
// Manifest V3 service workers are suspended by Chrome after ~30 seconds without events, which
// would silently kill a long-lived WebSocket. The side-panel page stays alive for as long as it is
// open, so the connection (and its heartbeat timer) belongs here.
//
// The kill switch: halt() sends a `halt` message (best effort), closes the socket at once and
// switches reconnecting off. start() refuses to run while the switch is halted.

import { CLIENT_NAME, loadSettings, toWebSocketUrl } from "../shared/config";
import {
  BEARER_PREFIX,
  PROTOCOL_VERSION,
  SUBPROTOCOL,
  parseEnvelope,
  type Envelope,
  type HelloAckPayload,
  type MessageType,
} from "../shared/protocol";
import { ApiError, createSession } from "./api";

export type ConnectionStatus = "connecting" | "connected" | "disconnected" | "unauthorized";
export type NoteLevel = "info" | "warn" | "error";

export interface ClientEvents {
  onStatus(status: ConnectionStatus, detail: string): void;
  onEnvelope(envelope: Envelope): void;
  onHelloAck(payload: HelloAckPayload): void;
  onNote(text: string, level: NoteLevel): void;
}

const HELLO_TIMEOUT_MS = 5_000;
const BACKOFF_BASE_MS = 1_000;
const BACKOFF_MAX_MS = 15_000;
const EXTENSION_VERSION = chrome.runtime.getManifest().version;

export class ReactStreamClient {
  private ws: WebSocket | null = null;
  private sessionId = "";
  private seq = 0;
  private attempt = 0;
  private generation = 0; // bumped on every (re)connect so late callbacks from old sockets are ignored
  private stopped = true;
  private ready = false; // hello_ack received
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private helloTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private readonly events: ClientEvents,
    private readonly isHalted: () => boolean,
  ) {}

  get isReady(): boolean {
    return this.ready && this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  start(): void {
    if (this.isHalted()) return;
    this.stopped = false;
    void this.connect();
  }

  stop(): void {
    this.stopped = true;
    this.teardown(1000, "client stopping");
  }

  /** User-initiated reconnect: reset the backoff and try right away. */
  reconnectNow(): void {
    if (this.isHalted()) return;
    this.stopped = false;
    this.attempt = 0;
    this.teardown(1000, "reconnect requested");
    void this.connect();
  }

  /** Kill switch. Tell the backend (best effort), then close immediately and stop reconnecting. */
  halt(reason: string): void {
    this.stopped = true;
    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.ready) {
      try {
        this.send("halt", { reason: reason.slice(0, 200) });
      } catch {
        // closing is what matters
      }
    }
    this.teardown(1000, "kill switch");
  }

  sendTelemetry(payload: object): boolean {
    return this.isReady && this.send("telemetry", payload as Record<string, unknown>);
  }

  sendDecision(findingId: string, decision: "approve" | "reject", note?: string): boolean {
    const payload: Record<string, unknown> = { finding_id: findingId, decision };
    if (note) payload["note"] = note.slice(0, 2000);
    return this.isReady && this.send("review_decision", payload);
  }

  // ------------------------------------------------------------------ connect

  private async connect(): Promise<void> {
    const generation = ++this.generation;
    this.clearTimers();
    this.ready = false;
    this.events.onStatus("connecting", "Requesting session...");

    const settings = await loadSettings();
    let token: string;
    try {
      const session = await createSession(settings);
      token = session.token;
      if (generation !== this.generation) return;
      this.sessionId = session.session_id;
      this.seq = 0;
      this.events.onNote(`Session ${shortId(session.session_id)} issued`, "info");
    } catch (error) {
      if (generation !== this.generation) return;
      const message = describe(error);
      this.events.onNote(`Session request failed: ${message}`, "error");
      if (error instanceof ApiError && error.status === 401) {
        // A wrong or missing pairing token will not fix itself: stop retrying until Settings change.
        this.events.onStatus("unauthorized", message);
        return;
      }
      this.events.onStatus("disconnected", message);
      this.scheduleReconnect();
      return;
    }
    if (this.isHalted() || this.stopped) return;

    const url = toWebSocketUrl(settings.backendUrl, "/ws/react-stream");
    let socket: WebSocket;
    try {
      // The token travels in the subprotocol header: browsers cannot set Authorization on a
      // WebSocket, and a query-string token would end up in server access logs.
      socket = new WebSocket(url, [SUBPROTOCOL, BEARER_PREFIX + token]);
    } catch (error) {
      this.events.onNote(`Could not open WebSocket: ${describe(error)}`, "error");
      this.events.onStatus("disconnected", "WebSocket error");
      this.scheduleReconnect();
      return;
    }
    this.ws = socket;
    this.events.onStatus("connecting", "Opening WebSocket...");

    socket.onopen = () => {
      if (generation !== this.generation) return;
      this.send("hello", {
        client: CLIENT_NAME,
        client_version: EXTENSION_VERSION,
        protocol_version: PROTOCOL_VERSION,
      });
      this.helloTimer = setTimeout(() => {
        this.events.onNote("No hello_ack received; reconnecting", "warn");
        socket.close(4000, "hello timeout");
      }, HELLO_TIMEOUT_MS);
    };

    socket.onmessage = (event: MessageEvent) => {
      if (generation !== this.generation) return;
      this.handleFrame(event.data);
    };

    socket.onerror = () => {
      // The browser hides the reason on purpose; onclose follows and carries the code.
      if (generation !== this.generation) return;
      this.events.onNote("WebSocket error", "warn");
    };

    socket.onclose = (event: CloseEvent) => {
      if (generation !== this.generation) return;
      this.clearTimers();
      this.ws = null;
      this.ready = false;
      const detail = closeDescription(event);
      this.events.onNote(`Disconnected: ${detail}`, "warn");
      this.events.onStatus("disconnected", detail);
      this.scheduleReconnect();
    };
  }

  // ------------------------------------------------------------------ frames

  private handleFrame(data: unknown): void {
    if (typeof data !== "string") {
      this.events.onNote("Ignored a non-text frame", "warn");
      return;
    }
    const envelope = parseEnvelope(data);
    if (!envelope) {
      this.events.onNote("Ignored a malformed frame from the server", "warn");
      return;
    }
    if (envelope.type === "hello_ack") {
      const ack = envelope.payload as unknown as HelloAckPayload;
      if (this.helloTimer) clearTimeout(this.helloTimer);
      this.helloTimer = null;
      this.attempt = 0;
      this.ready = true;
      this.startHeartbeat(ack.heartbeat_interval_s);
      this.events.onStatus("connected", `Session ${shortId(ack.session_id)}`);
      this.events.onHelloAck(ack);
    }
    this.events.onEnvelope(envelope);
  }

  private send(type: MessageType, payload: Record<string, unknown> = {}): boolean {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return false;
    const envelope: Envelope = {
      type,
      session_id: this.sessionId,
      seq: ++this.seq,
      timestamp: new Date().toISOString(),
      payload,
    };
    this.ws.send(JSON.stringify(envelope));
    return true;
  }

  // ------------------------------------------------------------------ timers

  private startHeartbeat(intervalSeconds: number): void {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    const ms = Math.max(5, intervalSeconds) * 1000;
    this.heartbeatTimer = setInterval(() => this.send("heartbeat"), ms);
  }

  private scheduleReconnect(): void {
    if (this.stopped || this.isHalted() || this.reconnectTimer) return;
    const delay = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** this.attempt);
    const jittered = Math.round(delay * (0.8 + Math.random() * 0.4));
    this.attempt += 1;
    this.events.onNote(`Reconnecting in ${(jittered / 1000).toFixed(1)}s (attempt ${this.attempt})`, "info");
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.isHalted() && !this.stopped) void this.connect();
    }, jittered);
  }

  private clearTimers(): void {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    if (this.helloTimer) clearTimeout(this.helloTimer);
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.heartbeatTimer = this.helloTimer = this.reconnectTimer = null;
  }

  private teardown(code: number, reason: string): void {
    this.generation += 1; // orphan callbacks from the socket being closed
    this.clearTimers();
    this.ready = false;
    const socket = this.ws;
    this.ws = null;
    if (socket && socket.readyState <= WebSocket.OPEN) socket.close(code, reason);
    this.events.onStatus("disconnected", reason);
  }
}

// ---------------------------------------------------------------------- helpers

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function shortId(id: string): string {
  return id.length > 10 ? `${id.slice(0, 8)}...` : id;
}

function closeDescription(event: CloseEvent): string {
  const known: Record<number, string> = {
    1000: "closed normally",
    1006: "connection lost or rejected (server down, bad token or origin)",
    1009: "message too large",
    4000: "handshake timed out",
    4401: "authentication failed or expired",
    4403: "origin not allowed",
    4408: "idle timeout",
    4409: "session already connected elsewhere",
  };
  const text = known[event.code] ?? "closed";
  return `${text} (code ${event.code})`;
}

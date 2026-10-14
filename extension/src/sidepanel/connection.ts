// WebSocket client for /ws/react-stream.
//
// WHY THIS LIVES IN THE SIDE PANEL AND NOT IN THE SERVICE WORKER:
// Manifest V3 service workers are suspended by Chrome after ~30 seconds without events, which
// would silently kill a long-lived WebSocket. The side-panel page stays alive for as long as it is
// open, so the connection (and its heartbeat timer) belongs here. The service worker only wires up
// "open the panel when the toolbar icon is clicked".

import { CLIENT_NAME, loadSettings, toWebSocketUrl, type Settings } from "../shared/config";
import {
  BEARER_PREFIX,
  PROTOCOL_VERSION,
  SUBPROTOCOL,
  parseEnvelope,
  type Envelope,
  type ErrorPayload,
  type HelloAckPayload,
  type MessageType,
  type SessionResponse,
} from "../shared/protocol";

export type ConnectionStatus = "connecting" | "connected" | "disconnected";
export type NoteLevel = "info" | "warn" | "error";

export interface ClientEvents {
  onStatus(status: ConnectionStatus, detail: string): void;
  onMessage(direction: "in" | "out", envelope: Envelope): void;
  onHelloAck(payload: HelloAckPayload): void;
  onNote(text: string, level: NoteLevel): void;
}

const SESSION_REQUEST_TIMEOUT_MS = 5_000;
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
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private helloTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(private readonly events: ClientEvents) {}

  start(): void {
    this.stopped = false;
    void this.connect();
  }

  stop(): void {
    this.stopped = true;
    this.teardown(1000, "client stopping");
  }

  /** User-initiated reconnect: reset the backoff and try right away. */
  reconnectNow(): void {
    this.stopped = false;
    this.attempt = 0;
    this.teardown(1000, "reconnect requested");
    void this.connect();
  }

  // ------------------------------------------------------------------ connect

  private async connect(): Promise<void> {
    const generation = ++this.generation;
    this.clearTimers();
    this.events.onStatus("connecting", "Requesting session...");

    let settings: Settings;
    let session: SessionResponse;
    try {
      settings = await loadSettings();
      session = await this.requestSession(settings);
    } catch (error) {
      if (generation !== this.generation) return;
      this.events.onNote(`Session request failed: ${describe(error)}`, "error");
      this.events.onStatus("disconnected", "Backend unreachable");
      this.scheduleReconnect();
      return;
    }
    if (generation !== this.generation) return;

    this.sessionId = session.session_id;
    this.seq = 0;
    this.events.onNote(`Session ${shortId(session.session_id)} issued (expires ${session.expires_at})`, "info");

    const url = toWebSocketUrl(settings.backendUrl, "/ws/react-stream");
    let socket: WebSocket;
    try {
      // The token travels in the subprotocol header: browsers cannot set Authorization on a
      // WebSocket, and a query-string token would end up in server access logs.
      socket = new WebSocket(url, [SUBPROTOCOL, BEARER_PREFIX + session.token]);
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
      const detail = closeDescription(event);
      this.events.onNote(`Disconnected: ${detail}`, "warn");
      this.events.onStatus("disconnected", detail);
      this.scheduleReconnect();
    };
  }

  private async requestSession(settings: Settings): Promise<SessionResponse> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), SESSION_REQUEST_TIMEOUT_MS);
    try {
      const response = await fetch(`${settings.backendUrl}/api/session`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ project_id: settings.projectId }),
        signal: controller.signal,
      });
      if (!response.ok) {
        const body = await response.text().catch(() => "");
        throw new Error(`HTTP ${response.status} ${body.slice(0, 120)}`.trim());
      }
      return (await response.json()) as SessionResponse;
    } finally {
      clearTimeout(timeout);
    }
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
    this.events.onMessage("in", envelope);

    switch (envelope.type) {
      case "hello_ack": {
        const ack = envelope.payload as unknown as HelloAckPayload;
        if (this.helloTimer) clearTimeout(this.helloTimer);
        this.helloTimer = null;
        this.attempt = 0;
        this.startHeartbeat(ack.heartbeat_interval_s);
        this.events.onStatus("connected", `Session ${shortId(ack.session_id)}`);
        this.events.onHelloAck(ack);
        break;
      }
      case "error": {
        const err = envelope.payload as unknown as ErrorPayload;
        this.events.onNote(`Server error ${err.code}: ${err.message}`, "error");
        break;
      }
      default:
        break; // heartbeat replies and (later) agent messages are only logged
    }
  }

  private send(type: MessageType, payload: Record<string, unknown> = {}): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    const envelope: Envelope = {
      type,
      session_id: this.sessionId,
      seq: ++this.seq,
      timestamp: new Date().toISOString(),
      payload,
    };
    this.ws.send(JSON.stringify(envelope));
    this.events.onMessage("out", envelope);
  }

  // ------------------------------------------------------------------ timers

  private startHeartbeat(intervalSeconds: number): void {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    const ms = Math.max(5, intervalSeconds) * 1000;
    this.heartbeatTimer = setInterval(() => this.send("heartbeat"), ms);
  }

  private scheduleReconnect(): void {
    if (this.stopped || this.reconnectTimer) return;
    const delay = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** this.attempt);
    const jittered = Math.round(delay * (0.8 + Math.random() * 0.4));
    this.attempt += 1;
    this.events.onNote(`Reconnecting in ${(jittered / 1000).toFixed(1)}s (attempt ${this.attempt})`, "info");
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      void this.connect();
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
    const socket = this.ws;
    this.ws = null;
    if (socket && socket.readyState <= WebSocket.OPEN) socket.close(code, reason);
    this.events.onStatus("disconnected", reason);
  }
}

// ---------------------------------------------------------------------- helpers

function describe(error: unknown): string {
  if (error instanceof DOMException && error.name === "AbortError") return "request timed out";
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

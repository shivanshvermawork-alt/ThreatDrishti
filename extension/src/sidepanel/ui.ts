// DOM layer for the side panel. Everything that comes from the network is inserted with
// textContent / createTextNode, never innerHTML: the server (and, indirectly, the inspected page)
// must not be able to inject markup into the extension UI.

import type { Envelope, HelloAckPayload } from "../shared/protocol";
import type { ConnectionStatus, NoteLevel } from "./connection";
import { shortId } from "./connection";

const MAX_LOG_ROWS = 400;

const STATUS_LABEL: Record<ConnectionStatus, string> = {
  connecting: "Connecting",
  connected: "Connected",
  disconnected: "Disconnected",
};

function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node as T;
}

function pad(n: number): string {
  return String(n).padStart(2, "0");
}

function clock(date = new Date()): string {
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function span(className: string, text: string): HTMLSpanElement {
  const node = document.createElement("span");
  node.className = className;
  node.textContent = text;
  return node;
}

/** One-line human summary of a protocol message for the log. */
function summarize(envelope: Envelope, direction: "in" | "out"): string {
  const p = envelope.payload as Record<string, unknown>;
  switch (envelope.type) {
    case "hello":
      return `${String(p["client"])} v${String(p["client_version"])}`;
    case "hello_ack":
      return `project ${String(p["project_id"])} · ${(p["tools"] as unknown[] | undefined)?.length ?? 0} tools`;
    case "heartbeat":
      return direction === "out" ? "ping" : "pong";
    case "error":
      return `${String(p["code"])}: ${String(p["message"])}`;
    case "telemetry":
      return String(p["url"] ?? "");
    case "telemetry_ack":
      return `logged #${String(p["audit_id"])}`;
    default:
      return `seq ${envelope.seq}`;
  }
}

export class Ui {
  private readonly status = el<HTMLElement>("status");
  private readonly statusLabel = el<HTMLElement>("status-label");
  private readonly statusDetail = el<HTMLElement>("status-detail");
  private readonly log = el<HTMLOListElement>("log");
  private readonly toolList = el<HTMLUListElement>("tool-list");

  constructor() {
    const hide = el<HTMLInputElement>("hide-heartbeats");
    hide.addEventListener("change", () => this.log.classList.toggle("hide-heartbeats", hide.checked));
    el<HTMLButtonElement>("clear-log").addEventListener("click", () => this.clearLog());
  }

  onReconnect(handler: () => void): void {
    el<HTMLButtonElement>("reconnect").addEventListener("click", handler);
  }

  setStatus(status: ConnectionStatus, detail: string): void {
    this.status.dataset["state"] = status;
    this.statusLabel.textContent = STATUS_LABEL[status];
    this.statusDetail.textContent = detail;
    if (status !== "connected") this.setSession(null);
  }

  setSession(ack: HelloAckPayload | null): void {
    el("info-project").textContent = ack?.project_id ?? "—";
    el("info-session").textContent = ack ? shortId(ack.session_id) : "—";
    el("info-server").textContent = ack ? `v${ack.server_version}` : "—";
    el("info-protocol").textContent = ack ? `v${ack.protocol_version}` : "—";

    this.toolList.replaceChildren();
    if (!ack) {
      const empty = document.createElement("li");
      empty.className = "chip chip-empty";
      empty.textContent = "available after handshake";
      this.toolList.append(empty);
      return;
    }
    for (const tool of ack.tools) {
      const chip = document.createElement("li");
      chip.className = "chip";
      chip.textContent = tool;
      this.toolList.append(chip);
    }
  }

  addMessage(direction: "in" | "out", envelope: Envelope): void {
    const row = this.makeRow(direction, envelope.type, undefined);
    const summary = row.querySelector("summary") as HTMLElement;
    summary.append(
      span("t", clock()),
      span("arrow", direction === "out" ? "→" : "←"),
      span("tag", envelope.type),
      span("msg", summarize(envelope, direction)),
    );
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(envelope, null, 2);
    row.append(pre);
    this.append(row);
  }

  addNote(text: string, level: NoteLevel): void {
    const row = this.makeRow("local", "note", level);
    const summary = row.querySelector("summary") as HTMLElement;
    summary.append(span("t", clock()), span("arrow", "·"), span("tag", level), span("msg", text));
    this.append(row);
  }

  clearLog(): void {
    this.log.replaceChildren();
  }

  private makeRow(dir: string, type: string, level: NoteLevel | undefined): HTMLDetailsElement {
    const row = document.createElement("details");
    row.className = "log-row";
    row.dataset["dir"] = dir;
    row.dataset["type"] = type;
    if (level) row.dataset["level"] = level;
    row.append(document.createElement("summary"));
    return row;
  }

  private append(row: HTMLElement): void {
    const nearBottom = this.log.scrollHeight - this.log.scrollTop - this.log.clientHeight < 40;
    this.log.append(row);
    while (this.log.childElementCount > MAX_LOG_ROWS) this.log.firstElementChild?.remove();
    if (nearBottom) this.log.scrollTop = this.log.scrollHeight;
  }
}

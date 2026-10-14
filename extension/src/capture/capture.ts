// Capture controller: the in-scope, observe-only telemetry pipeline, free of Chrome globals so the
// kill-switch and scope behaviour can be unit-tested. background.ts wires it to chrome.webRequest.
//
// What it does NOT do: it never blocks or modifies a request (the listeners are observe-only), it
// stores nothing for a tab whose main frame is out of scope, and after halt() it holds no
// telemetry and no listeners.

import { buildMarkers } from "../shared/markers";
import { isHostInScope, hostOf } from "../shared/scope";
import { buildTelemetry, type PageRecord, type TelemetryPayload } from "../shared/telemetry";
import type { PageSnapshot } from "../page/inject";
import type { RawHeader } from "../shared/redact";

export interface HeadersEvent {
  tabId: number;
  type: string;
  url: string;
  statusCode?: number;
  ip?: string;
  responseHeaders?: RawHeader[];
}

export interface RequestEvent {
  tabId: number;
  type: string;
  url: string;
}

/** The only things the controller needs from the browser: attach and detach its listeners. */
export interface ListenerPort {
  attach(handlers: { onHeaders(e: HeadersEvent): void; onRequest(e: RequestEvent): void }): void;
  detach(): void;
}

export interface CaptureOptions {
  /**
   * Called once per finished page load with the redacted telemetry. Return (or resolve to) true
   * when a side panel took it; otherwise it stays buffered until a panel asks for it.
   */
  emit(telemetry: TelemetryPayload): boolean | Promise<boolean>;
  now?: () => Date;
  maxTabs?: number;
  maxBuffered?: number;
}

export class CaptureController {
  private rules: string[] = [];
  private armed = false;
  private attached = false;
  private readonly records = new Map<number, PageRecord>();
  private readonly finished = new Set<number>();
  private buffered: TelemetryPayload[] = [];
  private readonly now: () => Date;
  private readonly maxTabs: number;
  private readonly maxBuffered: number;

  constructor(
    private readonly port: ListenerPort,
    private readonly options: CaptureOptions,
  ) {
    this.now = options.now ?? (() => new Date());
    this.maxTabs = options.maxTabs ?? 50;
    this.maxBuffered = options.maxBuffered ?? 20;
  }

  get isArmed(): boolean {
    return this.armed;
  }
  get listenersAttached(): boolean {
    return this.attached;
  }
  get openRecords(): number {
    return this.records.size;
  }
  get bufferedCount(): number {
    return this.buffered.length;
  }
  get scope(): readonly string[] {
    return this.rules;
  }
  hasRecord(tabId: number): boolean {
    return this.records.has(tabId) && !this.finished.has(tabId);
  }
  recordUrl(tabId: number): string | null {
    return this.records.get(tabId)?.url ?? null;
  }
  /** A tab was closed: forget whatever it had in flight. */
  forgetTab(tabId: number): void {
    this.records.delete(tabId);
    this.finished.delete(tabId);
  }

  /** Attach the listeners (idempotent). Events are ignored until `arm()`. */
  attachListeners(): void {
    if (this.attached) return;
    this.port.attach({
      onHeaders: (e) => this.onHeaders(e),
      onRequest: (e) => this.onRequest(e),
    });
    this.attached = true;
  }

  /** Start capturing for these scope rules. An empty scope captures nothing. */
  arm(rules: readonly string[]): void {
    this.rules = [...rules];
    this.armed = true;
    this.attachListeners();
    this.dropOutOfScope();
  }

  /** Scope changed while armed. */
  setScope(rules: readonly string[]): void {
    this.rules = [...rules];
    this.dropOutOfScope();
  }

  /** Kill switch: stop observing, forget everything held in memory. */
  halt(): void {
    this.armed = false;
    this.port.detach();
    this.attached = false;
    this.records.clear();
    this.finished.clear();
    this.buffered = [];
  }

  private dropOutOfScope(): void {
    for (const [tabId, record] of this.records) {
      const host = hostOf(record.url);
      if (!host || !isHostInScope(host, this.rules)) this.records.delete(tabId);
    }
  }

  // ------------------------------------------------------------------ listeners

  onHeaders(event: HeadersEvent): void {
    if (!this.armed || event.tabId < 0 || event.type !== "main_frame") return;
    const host = hostOf(event.url);
    if (!host || !isHostInScope(host, this.rules)) {
      // a tab that navigated out of scope must not keep an earlier in-scope record
      this.records.delete(event.tabId);
      this.finished.delete(event.tabId);
      return; // out of scope: ignored, not stored
    }
    if (this.records.size >= this.maxTabs && !this.records.has(event.tabId)) return;
    this.finished.delete(event.tabId);
    this.records.set(event.tabId, {
      tabId: event.tabId,
      url: event.url,
      statusCode: event.statusCode,
      remoteIp: event.ip,
      rawHeaders: event.responseHeaders ? [...event.responseHeaders] : [],
      scriptUrls: [],
      domMarkers: [],
      startedAt: this.now().getTime(),
    });
  }

  onRequest(event: RequestEvent): void {
    if (!this.armed || event.tabId < 0 || event.type !== "script") return;
    const record = this.records.get(event.tabId);
    if (!record || this.finished.has(event.tabId)) return; // only scripts of an in-scope page
    if (record.scriptUrls.length < 300) record.scriptUrls.push(event.url);
  }

  // ------------------------------------------------------------------ page facts

  /** Merge what the injected functions read, then finish the page. */
  pageRead(
    tabId: number,
    url: string,
    snapshot: Partial<PageSnapshot> | null,
    globals: Record<string, unknown> | null,
  ): TelemetryPayload | null {
    if (!this.armed) return null;
    const record = this.records.get(tabId);
    if (!record) return null;
    // the page may have navigated since the headers were seen: only accept facts for that page
    if (hostOf(url) !== hostOf(record.url)) return null;
    record.domMarkers = buildMarkers(snapshot, globals);
    return this.finish(tabId);
  }

  /** Finish a page without DOM facts (injection failed or timed out). */
  finishWithoutPage(tabId: number): TelemetryPayload | null {
    if (!this.armed) return null;
    return this.finish(tabId);
  }

  private finish(tabId: number): TelemetryPayload | null {
    const record = this.records.get(tabId);
    if (!record || this.finished.has(tabId)) return null;
    this.finished.add(tabId);
    const telemetry = buildTelemetry(record, this.now());
    this.records.delete(tabId);
    if (!telemetry) return null;
    this.buffered.push(telemetry);
    if (this.buffered.length > this.maxBuffered) this.buffered.shift();
    void Promise.resolve(this.options.emit(telemetry))
      .then((delivered) => {
        if (delivered) this.buffered = this.buffered.filter((item) => item !== telemetry);
      })
      .catch(() => undefined); // undelivered: stays buffered
    return telemetry;
  }

  /** Telemetry no panel has taken yet. Cleared by `halt()`. */
  drainBuffered(): TelemetryPayload[] {
    const items = this.buffered;
    this.buffered = [];
    return items;
  }
}

// Side panel entry point: wires the connection, the kill switch, scope management and the six screens.

import {
  PENDING_KEY,
  VIEW_KEY,
  loadScope,
  loadSettings,
  saveScope,
  saveSettings,
  type Settings,
} from "../shared/config";
import { KILL_SWITCH_KEY, KillSwitch, chromeStateStore, type HaltState } from "../shared/killswitch";
import type { Envelope, ReviewCardPayload, RuntimeMessage } from "../shared/protocol";
import { addRule, originPatternsFor, removeRule } from "../shared/scope";
import {
  ApiError,
  PairError,
  exportAdvisories,
  getComparison,
  getProject,
  listFindings,
  putScope,
  redeemPairing,
  type ExportFormat,
} from "./api";
import { errorKindForPairing, friendlyError, normalizeCode, type ErrorKind } from "./wizard";
import { ReactStreamClient, type ConnectionStatus } from "./connection";
import { byId, downloadBlob, toast } from "./dom";
import { groundingView } from "./grounding";
import { buildReport, detectedFromStream, summaryText, type ProgramRow } from "./report";
import { cardsForSite, scanSteps, screenFor, tamperTile, type Screen } from "./screens";
import {
  IDLE_RUN,
  applyEnvelope,
  applyHalt,
  cardList,
  hostFromUrl,
  initialState,
  markBusy,
  pushItem,
  upsertCard,
  type AppState,
} from "./store";
import {
  FLAWS_SHOWN_FIRST,
  renderAddMessage,
  renderChrome,
  renderConnectMessage,
  renderGrounding,
  renderIssue,
  renderPrint,
  renderReport,
  renderScanning,
  renderSettings,
  renderStream,
  type ScopeView,
} from "./views";

const DECISION_TIMEOUT_MS = 8_000;
/** After "Check again" the panel waits this long for the page to arrive before going back to the report. */
const WAIT_FOR_PAGE_MS = 20_000;

const killSwitch = new KillSwitch(chromeStateStore());
let state: AppState = initialState();
let settings: Settings;
let backendCidrs: string[] = [];
let renderQueued = false;

let detail = false; // Technical report detail; false is Simple
let override: "settings" | "issue" | null = null;
let issueKey: string | null = null;
let issueShown = FLAWS_SHOWN_FIRST;
let skippedAdd = false;
let waitingUntil = 0;
let connectNote: { text: string; tone: "bad" | "info" } | null = null;
let lastPending = -1;
const scopeView: ScopeView = { rules: [], granted: {}, syncedAt: null, syncError: null };

// ---------------------------------------------------------------------- state and rendering

function setState(next: AppState): void {
  state = next;
  scheduleRender();
}

function scheduleRender(): void {
  if (renderQueued) return;
  renderQueued = true;
  requestAnimationFrame(() => {
    renderQueued = false;
    render();
  });
}

function canDecide(): boolean {
  return state.conn.status === "connected" && !state.halted.halted;
}

function isWaiting(): boolean {
  return Date.now() < waitingUntil;
}

function emptyReportText(): string {
  if (state.halted.halted) return "Checking is off. Turn it on in Settings to check a site.";
  if (!settings?.apiToken) return friendlyError("not_paired");
  if (state.conn.status === "disconnected" && !state.session) return friendlyError("backend_down");
  if (state.run.state === "finished") return "The check finished, but no software was recognised on this page.";
  return "Nothing has been checked yet. Open one of your allowed sites in this browser, then press Check again.";
}

function baseScreen(hasFindings: boolean): Screen {
  return screenFor({
    paired: Boolean(settings?.apiToken),
    scopeCount: scopeView.rules.length,
    running: state.run.state === "running" || isWaiting(),
    hasFindings,
    skippedAdd,
    override,
  });
}

function render(): void {
  const cards = cardsForSite(cardList(state), state.target);
  const model = buildReport(cards, detectedFromStream(state.stream));
  let screen = baseScreen(cards.length > 0);
  const program = screen === "issue" ? model.programs.find((p) => p.key === issueKey && p.flaws > 0) : undefined;
  if (screen === "issue" && !program) {
    override = null; // the program is gone (every flaw marked not relevant, or a new run)
    screen = baseScreen(cards.length > 0);
  }
  renderChrome(state, screen, screen === "settings" && !settings?.apiToken ? "Back" : "Report");

  const pending = cards.filter((c) => c.status === "pending").length;
  const approved = cards.filter((c) => c.status === "approved").length;
  const finishedAt = lastCheckedAt(cards);
  const site = siteOf(cards);
  const tamper = state.run.state === "finished" ? tamperTile(state.run.injectionFlags, state.run.incomplete, state.run.guardRemovals) : null;

  if (screen === "connect") renderConnectMessage(connectNote);
  if (screen === "scanning") renderScanning(state, scanSteps(state));
  if (screen === "report") {
    renderReport(
      model,
      {
        site,
        finishedAt,
        now: new Date(),
        tamper,
        halted: state.halted.halted,
        emptyText: model.programs.length === 0 ? emptyReportText() : null,
        detail,
        approved,
      },
      openProgram,
    );
    if (detail) renderStream(state);
  }
  if (screen === "issue" && program) {
    renderIssue(
      program,
      { detail, canDecide: canDecide(), busy: state.busy, shown: issueShown },
      {
        onDecision,
        onShowAll: () => {
          issueShown = Number.MAX_SAFE_INTEGER;
          render();
        },
      },
    );
  }
  if (screen === "settings") {
    const connected = state.conn.status === "connected";
    renderSettings(
      state,
      {
        halted: state.halted.halted,
        connected,
        detail,
        lastCheckedHost: site,
        flawCount: model.flaws,
        appText: state.halted.halted
          ? "Checking is off"
          : connected
            ? "Connected on this computer"
            : state.conn.status === "connecting"
              ? "Connecting\u2026"
              : "Not connected",
      },
      scopeView,
      (rule) => void removeScopeRule(rule),
      (rule) => void grantRule(rule),
    );
  }
  if (pending !== lastPending) {
    lastPending = pending;
    void chrome.storage.local.set({ [PENDING_KEY]: pending }).catch(() => undefined); // toolbar badge
  }
}

/** The site the report is about: the live target, or the host the saved findings were seen on. */
function siteOf(cards: readonly ReviewCardPayload[]): string | null {
  return state.target ?? cards.map((c) => hostFromUrl(c.target_url)).find((h): h is string => h !== null) ?? null;
}

/** When the report was made: this run's finish time, or the newest saved finding. */
function lastCheckedAt(cards: readonly ReviewCardPayload[]): Date | null {
  if (state.run.finishedAt) return new Date(state.run.finishedAt);
  const stamps = cards.map((c) => c.created_at).filter((v): v is string => typeof v === "string" && !Number.isNaN(Date.parse(v)));
  if (stamps.length === 0) return null;
  return new Date(stamps.sort().at(-1) as string);
}

function openProgram(program: ProgramRow): void {
  override = "issue";
  issueKey = program.key;
  issueShown = FLAWS_SHOWN_FIRST;
  render();
  window.scrollTo({ top: 0 });
}

async function pairWithCode(
  raw: string,
  report: (note: { text: string; tone: "bad" | "info" } | null) => void,
): Promise<void> {
  const code = normalizeCode(raw);
  if (!code) {
    report({ text: "A connection code has 8 letters and digits, like ABCD 2345.", tone: "bad" });
    return;
  }
  report({ text: "Connecting\u2026", tone: "info" });
  try {
    const result = await redeemPairing(settings.backendUrl, code);
    settings = { ...settings, apiToken: result.token };
    await saveSettings(settings);
    fillSettings();
    report(null);
    skippedAdd = false;
    client.reconnectNow();
    render();
  } catch (error) {
    const kind: ErrorKind =
      error instanceof PairError ? errorKindForPairing(error.status, error.reason) : "unknown";
    report({ text: friendlyError(kind), tone: "bad" });
  }
}

function note(text: string, level: "info" | "warn" | "error"): void {
  if (level === "info") return; // routine connection chatter stays out of the stream
  setState(pushItem(state, { kind: level === "error" ? "error" : "note", title: level === "error" ? "Problem" : "Note", text }));
}

// ---------------------------------------------------------------------- connection

const client = new ReactStreamClient(
  {
    onStatus(status: ConnectionStatus, detail: string) {
      if (killSwitch.isHalted()) {
        setState({ ...state, conn: { status: "halted", detail: "Kill switch pressed" } });
        return;
      }
      setState({ ...state, conn: { status, detail } });
    },
    onEnvelope(envelope: Envelope) {
      setState(applyEnvelope(state, envelope));
      if (envelope.type === "error") {
        const message = String((envelope.payload as { message?: unknown }).message ?? "error");
        toast(message, "bad");
      }
    },
    onHelloAck() {
      void afterConnected();
    },
    onNote: note,
  },
  () => killSwitch.isHalted(),
);

async function afterConnected(): Promise<void> {
  void restoreFindings();
  void showGrounding();
  void syncScopeFromBackend();
  try {
    const reply = (await chrome.runtime.sendMessage({ type: "td.getBuffered" } satisfies RuntimeMessage)) as
      | { telemetry?: object[] }
      | undefined;
    for (const telemetry of reply?.telemetry ?? []) client.sendTelemetry(telemetry);
  } catch {
    // the service worker had nothing for us
  }
}

async function showGrounding(): Promise<void> {
  try {
    renderGrounding(groundingView(await getComparison(settings)));
  } catch {
    renderGrounding(groundingView(null));
  }
}

async function restoreFindings(): Promise<void> {
  try {
    const cards = await listFindings(settings);
    // Build on the state as it is NOW: messages arrived while the request was in flight.
    let next = state;
    for (const card of cards) next = upsertCard(next, card);
    setState(next);
  } catch (error) {
    note(`Could not load earlier findings: ${message(error)}`, "warn");
  } finally {
    setState(state);
  }
}

// Telemetry from the service worker. Answer {ok:true} only when it really went out; otherwise the
// worker keeps it buffered. A halted panel never takes any.
chrome.runtime.onMessage.addListener((raw: RuntimeMessage, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || raw?.type !== "td.telemetry") return false;
  const telemetry = raw.telemetry as { url?: string; headers?: object; script_urls?: unknown[]; dom_markers?: unknown[] };
  const sent = !killSwitch.isHalted() && client.sendTelemetry(telemetry as object);
  if (sent) {
    const host = safeHost(telemetry.url);
    setState(
      pushItem(
        { ...state, target: host ?? state.target },
        {
          kind: "telemetry",
          title: "Page captured",
          text: `${host ?? "page"}: ${Object.keys(telemetry.headers ?? {}).length} header(s), ${telemetry.script_urls?.length ?? 0} script URL(s), ${telemetry.dom_markers?.length ?? 0} marker(s). Cookie values and query tokens were removed in the browser.`,
        },
      ),
    );
  }
  sendResponse({ ok: sent });
  return false;
});

// ---------------------------------------------------------------------- kill switch

async function onKill(): Promise<void> {
  client.halt("kill switch pressed"); // close the socket first, synchronously
  try {
    await killSwitch.halt("kill switch pressed"); // persists; the worker follows via storage events
  } catch {
    toast("Halted, but the state could not be saved. Keep the panel open.", "bad");
  }
}

async function onRearm(): Promise<void> {
  try {
    await killSwitch.rearm();
    toast("Re-armed", "good");
  } catch {
    toast("Could not save the re-armed state.", "bad");
  }
}

function onHaltChanged(halt: HaltState): void {
  if (halt.halted === state.halted.halted && state.halted.at === halt.at) return;
  if (halt.halted) {
    client.halt("kill switch pressed");
    setState(applyHalt(state, halt));
    toast("HALTED: capture stopped, connection closed", "bad");
  } else {
    setState(applyHalt(state, halt));
    client.start();
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[KILL_SWITCH_KEY]) killSwitch.applyExternal(changes[KILL_SWITCH_KEY].newValue);
});

// ---------------------------------------------------------------------- review and export

function onDecision(card: ReviewCardPayload, decision: "approve" | "reject"): void {
  if (!client.sendDecision(card.finding_id, decision)) {
    toast("Not connected: the decision was not sent.", "bad");
    return;
  }
  setState(markBusy(state, card.finding_id));
  setTimeout(() => {
    if (state.busy.includes(card.finding_id)) {
      setState({ ...state, busy: state.busy.filter((id) => id !== card.finding_id) });
    }
  }, DECISION_TIMEOUT_MS);
}

async function onExport(format: ExportFormat): Promise<void> {
  try {
    const { blob, filename } = await exportAdvisories(settings, format);
    downloadBlob(blob, filename);
    toast(`Exported ${filename}`, "good");
  } catch (error) {
    toast(`Export failed: ${message(error)}`, "bad");
  }
}

// ---------------------------------------------------------------------- scope

async function refreshScopeView(): Promise<void> {
  const stored = await loadScope();
  scopeView.rules = stored.domains;
  scopeView.syncedAt = stored.syncedAt;
  const granted: Record<string, boolean> = {};
  for (const rule of stored.domains) {
    try {
      granted[rule] = await chrome.permissions.contains({ origins: originPatternsFor([rule]) });
    } catch {
      granted[rule] = false;
    }
  }
  scopeView.granted = granted;
  render();
}

function showScopeError(text: string | null): void {
  const el = byId("scope-error");
  el.hidden = text === null;
  el.textContent = text ?? "";
}

async function pushScopeToBackend(domains: string[]): Promise<string[]> {
  const response = await putScope(settings, domains, backendCidrs);
  backendCidrs = response.scope.allowed_cidrs;
  const accepted = response.scope.allowed_domains; // canonical form: the backend decides
  await saveScope({ domains: accepted, syncedAt: new Date().toISOString() });
  scopeView.syncError = null;
  return accepted;
}

/** Allow a site: Chrome access first (it needs the click), then the backend. True when the site is in scope afterwards. */
async function addScopeRule(
  input: string,
  report: (text: string | null) => void = showScopeError,
): Promise<boolean> {
  report(null);
  const current = (await loadScope()).domains;
  const result = addRule(current, input);
  if (!result.ok) {
    if (/already in scope/.test(result.error)) return true; // nothing to add, the site can be checked
    report(result.error);
    return false;
  }
  // chrome.permissions.request needs a user gesture, so it comes first, straight from the submit.
  const patterns = originPatternsFor([result.rule]);
  let granted = false;
  try {
    granted = await chrome.permissions.request({ origins: patterns });
  } catch (error) {
    report(`Chrome refused the access request: ${message(error)}`);
    return false;
  }
  if (!granted) {
    report(friendlyError("permission_denied"));
    return false;
  }
  let ok = false;
  try {
    await ensureBackendCidrs();
    await pushScopeToBackend(result.rules);
    toast(`${result.rule} allowed`, "good");
    ok = true;
  } catch (error) {
    scopeView.syncError = message(error);
    report(friendlyError("scope_refused", message(error)));
    await releaseUnusedPermissions(patterns, current);
  }
  await refreshScopeView();
  return ok;
}

async function removeScopeRule(rule: string): Promise<void> {
  showScopeError(null);
  const current = (await loadScope()).domains;
  const remaining = removeRule(current, rule);
  try {
    await ensureBackendCidrs();
    await pushScopeToBackend(remaining);
    await releaseUnusedPermissions(originPatternsFor([rule]), remaining);
  } catch (error) {
    scopeView.syncError = message(error);
    showScopeError(`The backend did not accept the change: ${message(error)}`);
  }
  await refreshScopeView();
}

async function grantRule(rule: string): Promise<void> {
  try {
    const ok = await chrome.permissions.request({ origins: originPatternsFor([rule]) });
    if (!ok) toast("Access was not granted.", "bad");
  } catch (error) {
    toast(message(error), "bad");
  }
  await refreshScopeView();
}

/** Drop browser access that no remaining scope rule needs. */
async function releaseUnusedPermissions(patterns: string[], remaining: string[]): Promise<void> {
  const stillNeeded = new Set(originPatternsFor(remaining));
  const unused = patterns.filter((p) => !stillNeeded.has(p));
  if (unused.length === 0) return;
  try {
    await chrome.permissions.remove({ origins: unused });
  } catch {
    // best effort
  }
}

async function ensureBackendCidrs(): Promise<void> {
  const project = await getProject(settings);
  backendCidrs = project.scope.allowed_cidrs; // PUT replaces the whole scope; keep the CIDRs as they are
}

/** The backend is the authority: adopt its domain list when it differs from ours. */
async function syncScopeFromBackend(): Promise<void> {
  try {
    const project = await getProject(settings);
    backendCidrs = project.scope.allowed_cidrs;
    const local = (await loadScope()).domains;
    const remote = project.scope.allowed_domains;
    if (JSON.stringify([...local].sort()) !== JSON.stringify([...remote].sort())) {
      await saveScope({ domains: remote, syncedAt: new Date().toISOString() });
      note("Scope was replaced by the backend's list (the backend is the authority).", "warn");
    } else {
      await saveScope({ domains: remote, syncedAt: new Date().toISOString() });
    }
    scopeView.syncError = null;
  } catch (error) {
    scopeView.syncError = message(error);
  }
  await refreshScopeView();
}

// ---------------------------------------------------------------------- settings

function fillSettings(): void {
  byId<HTMLInputElement>("set-backend").value = settings.backendUrl;
  byId<HTMLInputElement>("set-project").value = settings.projectId;
  byId<HTMLInputElement>("set-token").value = settings.apiToken;
}

async function onSaveSettings(): Promise<void> {
  const backendUrl = byId<HTMLInputElement>("set-backend").value.trim().replace(/\/+$/, "");
  const out = byId("settings-msg");
  try {
    const parsed = new URL(backendUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new Error("bad scheme");
  } catch {
    out.textContent = "The app address must start with http:// or https://";
    return;
  }
  settings = {
    backendUrl,
    projectId: byId<HTMLInputElement>("set-project").value.trim() || "default",
    apiToken: byId<HTMLInputElement>("set-token").value.trim(),
  };
  await saveSettings(settings);
  out.textContent = "Saved.";
  setState({ ...state, conn: { status: "connecting", detail: "Reconnecting..." } });
  client.reconnectNow();
}

// ---------------------------------------------------------------------- report actions

/** Reload the tab the reader is looking at, so the capture runs again. Needs no extra permission. */
async function recheckActiveTab(): Promise<void> {
  if (state.halted.halted) {
    toast("Checking is off. Turn it on in Settings first.", "bad");
    return;
  }
  try {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (tab?.id === undefined) throw new Error("no tab");
    waitingUntil = Date.now() + WAIT_FOR_PAGE_MS;
    setTimeout(scheduleRender, WAIT_FOR_PAGE_MS + 50);
    await chrome.tabs.reload(tab.id);
    scheduleRender();
  } catch {
    waitingUntil = 0;
    toast("Open the site in a tab, then press Check again.", "bad");
  }
}

function reportParts(): { model: ReturnType<typeof buildReport>; pending: number } {
  const cards = cardsForSite(cardList(state), state.target);
  return { model: buildReport(cards, detectedFromStream(state.stream)), pending: cards.filter((c) => c.status === "pending").length };
}

async function onCopySummary(): Promise<void> {
  const { model, pending } = reportParts();
  const when = lastCheckedAt(cardList(state)) ?? new Date();
  try {
    await navigator.clipboard.writeText(summaryText(siteOf(cardList(state)), model, when, pending));
    toast("Summary copied", "good");
  } catch {
    toast("Could not copy. Select the text in the report instead.", "bad");
  }
}

function onSavePdf(): void {
  const { model, pending } = reportParts();
  const finishedAt = lastCheckedAt(cardList(state));
  const tamper = state.run.state === "finished" ? tamperTile(state.run.injectionFlags, state.run.incomplete, state.run.guardRemovals) : null;
  renderPrint(model, siteOf(cardList(state)), finishedAt, new Date(), tamper, pending);
  window.print(); // the print stylesheet shows only this block; choose "Save as PDF" in the dialog
}

async function onStopAll(): Promise<void> {
  await onKill();
  setState({ ...state, cards: {}, cardOrder: [], stream: [], busy: [], target: null, run: { ...IDLE_RUN, confidence: [] } });
  override = null;
  toast("Stopped. This panel is cleared.", "good");
}

// ---------------------------------------------------------------------- controls

function updateAddButton(): void {
  const site = byId<HTMLInputElement>("site-input").value.trim();
  byId<HTMLButtonElement>("add-btn").disabled = !(byId<HTMLInputElement>("own-site").checked && site.length > 0);
}

function wireControls(): void {
  byId("connect-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void pairWithCode(byId<HTMLInputElement>("code").value, (m) => {
      connectNote = m;
      renderConnectMessage(m);
    });
  });

  byId("site-input").addEventListener("input", updateAddButton);
  byId("own-site").addEventListener("change", updateAddButton);
  byId("add-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (byId<HTMLButtonElement>("add-btn").disabled) return;
    void (async () => {
      const ok = await addScopeRule(byId<HTMLInputElement>("site-input").value, renderAddMessage);
      if (ok) {
        byId<HTMLInputElement>("site-input").value = "";
        byId<HTMLInputElement>("own-site").checked = false;
        updateAddButton();
        await recheckActiveTab();
        render();
      }
    })();
  });
  byId("add-skip").addEventListener("click", () => {
    skippedAdd = true;
    render();
  });

  byId("open-settings").addEventListener("click", () => {
    override = "settings";
    render();
    window.scrollTo({ top: 0 });
  });
  byId("back").addEventListener("click", () => {
    override = null;
    render();
    window.scrollTo({ top: 0 });
  });
  byId("check-again").addEventListener("click", () => void recheckActiveTab());
  byId("scan-stop").addEventListener("click", () => {
    waitingUntil = 0;
    void onKill();
    toast("Checking stopped and turned off. Turn it back on in Settings.", "info");
  });
  byId("save-pdf").addEventListener("click", onSavePdf);
  byId("copy-summary").addEventListener("click", () => void onCopySummary());
  byId("export-md").addEventListener("click", () => void onExport("markdown"));
  byId("export-json").addEventListener("click", () => void onExport("json"));

  byId("checking-toggle").addEventListener("click", () => void (killSwitch.isHalted() ? onRearm() : onKill()));
  byId("stop-all").addEventListener("click", () => void onStopAll());
  byId("reconnect").addEventListener("click", () => {
    client.reconnectNow();
    toast("Reconnecting\u2026", "info");
  });
  for (const [id, technical] of [["view-simple", false], ["view-detailed", true]] as const) {
    byId(id).addEventListener("click", () => {
      detail = technical;
      void chrome.storage.local.set({ [VIEW_KEY]: technical ? "detailed" : "simple" }).catch(() => undefined);
      render();
    });
  }
  byId("scope-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      const input = byId<HTMLInputElement>("scope-input");
      if (await addScopeRule(input.value)) input.value = "";
    })();
  });
  byId("settings-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void onSaveSettings();
  });
}

// ---------------------------------------------------------------------- helpers

function message(error: unknown): string {
  return error instanceof ApiError || error instanceof Error ? error.message : String(error);
}

function safeHost(url: string | undefined): string | null {
  try {
    return url ? new URL(url).host : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------- start

async function main(): Promise<void> {
  wireControls();
  try {
    const stored = await chrome.storage.local.get(VIEW_KEY);
    detail = stored[VIEW_KEY] === "detailed";
  } catch {
    // preferences are cosmetic
  }

  settings = await loadSettings();
  fillSettings();
  const halt = await killSwitch.load();
  killSwitch.subscribe(onHaltChanged); // after load(): opening a halted panel is not a new halt
  state = { ...state, halted: halt, conn: halt.halted ? { status: "halted", detail: "Checking is off" } : state.conn };
  render();
  await refreshScopeView();

  if (halt.halted) return; // stays halted until the user turns checking back on
  if (!settings.apiToken) {
    setState({ ...state, conn: { status: "unauthorized", detail: friendlyError("not_paired") } });
    return; // the Connect screen asks for the code
  }
  client.start();
}

void main();

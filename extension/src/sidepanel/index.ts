// Side panel entry point: wires the connection, the kill switch, scope management and the views.

import {
  PENDING_KEY,
  THEME_KEY,
  VIEW_KEY,
  WIZARD_KEY,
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
import { safetyItems, shortcutAction, stepFocus, summaryStrip } from "./chrome-ui";
import { errorKindForPairing, friendlyError, normalizeCode, wizardState, type ErrorKind } from "./wizard";
import { ReactStreamClient, type ConnectionStatus } from "./connection";
import { byId, downloadBlob, toast } from "./dom";
import type { StatusFilter } from "./grouping";
import { groundingView } from "./grounding";
import {
  applyEnvelope,
  applyHalt,
  cardList,
  initialState,
  markBusy,
  pushItem,
  upsertCard,
  type AppState,
} from "./store";
import {
  renderGrounding,
  renderHeader,
  renderHelp,
  renderMeter,
  renderReview,
  renderScope,
  renderSkeleton,
  renderStream,
  renderSummaryStrip,
  renderWizard,
  type ReviewUi,
  type ScopeView,
} from "./views";

const DECISION_TIMEOUT_MS = 8_000;

const killSwitch = new KillSwitch(chromeStateStore());
let state: AppState = initialState();
let settings: Settings;
let backendCidrs: string[] = [];
let hideSystem = false;
let renderQueued = false;

const reviewUi: ReviewUi = {
  detail: false,
  sort: "risk",
  filter: "pending",
  expanded: new Set(),
  canDecide: false,
};
let wizardDismissed = false;
let wizardNote: { text: string; tone: "bad" | "info" } | null = null;
let loadingFindings = true;
let currentTab = "live";
let lastPending = -1;
const scopeView: ScopeView = { rules: [], granted: {}, syncedAt: null, syncError: null };

// ---------------------------------------------------------------------- state and rendering

function setState(next: AppState): void {
  state = next;
  reviewUi.canDecide = state.conn.status === "connected" && !state.halted.halted;
  if (!renderQueued) {
    renderQueued = true;
    requestAnimationFrame(() => {
      renderQueued = false;
      render();
    });
  }
}

function wizardMessage(): { text: string; tone: "bad" | "info" } | null {
  if (wizardNote) return wizardNote;
  if (!settings) return null;
  // no explicit message: explain the connection state in plain words while the connect step is open
  if (!settings.apiToken) return { text: friendlyError("not_paired"), tone: "info" };
  if (state.conn.status === "disconnected" && !state.session) {
    return { text: friendlyError("backend_down"), tone: "bad" };
  }
  if (state.conn.status === "unauthorized") return { text: friendlyError("not_paired"), tone: "bad" };
  return null;
}

function render(): void {
  renderHeader(state);
  renderMeter(state);
  renderStream(state, hideSystem, !reviewUi.detail);
  renderReview(state, reviewUi, { onDecision });
  const cards = cardList(state);
  const pending = cards.filter((c) => c.status === "pending").length;
  const confidence = [...state.run.confidence].reverse().find((p) => p.value !== null)?.value ?? null;
  renderSummaryStrip(
    summaryStrip({
      host: state.target,
      round: state.run.round,
      maxRounds: state.run.maxRounds,
      confidence,
      cards,
      halted: state.halted.halted,
    }),
  );
  const wizard = wizardState({
    paired: Boolean(settings?.apiToken),
    connected: state.conn.status === "connected",
    scopeCount: scopeView.rules.length,
    pageSeen: state.run.state !== "idle" || state.stream.some((item) => item.kind === "telemetry"),
    cardCount: cards.length,
    decidedCount: cards.filter((c) => c.status !== "pending").length,
    dismissed: wizardDismissed,
  });
  const explain = wizard.current === "connect" || wizardNote ? wizardMessage() : null;
  renderWizard(wizard, wizardHandlers, explain);
  renderHelp(
    safetyItems({
      tools: state.session?.tools ?? [],
      scopeCount: scopeView.rules.length,
      pending,
      halted: state.halted.halted,
    }),
  );
  renderSkeleton(loadingFindings && cards.length === 0 && state.conn.status === "connected");
  byId("view-simple").setAttribute("aria-pressed", String(!reviewUi.detail));
  byId("view-detailed").setAttribute("aria-pressed", String(reviewUi.detail));
  if (pending !== lastPending) {
    lastPending = pending;
    void chrome.storage.local.set({ [PENDING_KEY]: pending }).catch(() => undefined); // toolbar badge
  }
}

const wizardHandlers = {
  onPair: (code: string) =>
    void pairWithCode(code, (m) => {
      wizardNote = m;
      render();
    }),
  onAddScope: (site: string) =>
    void addScopeRule(site, (text) => {
      wizardNote = text ? { text: friendlyError("scope_refused", text), tone: "bad" } : null;
      render();
    }),
  onOpenTab: (tab: string) => showTab(tab),
  onDismiss: () => {
    wizardDismissed = true;
    void chrome.storage.local.set({ [WIZARD_KEY]: true }).catch(() => undefined);
    render();
  },
};

async function pairWithCode(
  raw: string,
  report: (note: { text: string; tone: "bad" | "info" } | null) => void,
): Promise<void> {
  const code = normalizeCode(raw);
  if (!code) {
    report({ text: "A pairing code has 8 letters and digits, like ABCD-2345.", tone: "bad" });
    return;
  }
  report({ text: "Pairing...", tone: "info" });
  try {
    const result = await redeemPairing(settings.backendUrl, code);
    settings = { ...settings, apiToken: result.token };
    await saveSettings(settings);
    fillSettings();
    report({ text: "Paired. Connecting...", tone: "info" });
    client.reconnectNow();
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
  loadingFindings = true;
  try {
    const cards = await listFindings(settings);
    // Build on the state as it is NOW: messages arrived while the request was in flight.
    let next = state;
    for (const card of cards) next = upsertCard(next, card);
    setState(next);
  } catch (error) {
    note(`Could not load earlier findings: ${message(error)}`, "warn");
  } finally {
    loadingFindings = false;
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
  renderScope(scopeView, (rule) => void removeScopeRule(rule), (rule) => void grantRule(rule));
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

async function addScopeRule(
  input: string,
  report: (text: string | null) => void = showScopeError,
): Promise<void> {
  report(null);
  const current = (await loadScope()).domains;
  const result = addRule(current, input);
  if (!result.ok) {
    report(result.error);
    return;
  }
  // chrome.permissions.request needs a user gesture, so it comes first, straight from the submit.
  const patterns = originPatternsFor([result.rule]);
  let granted = false;
  try {
    granted = await chrome.permissions.request({ origins: patterns });
  } catch (error) {
    report(`Chrome refused the access request: ${message(error)}`);
    return;
  }
  if (!granted) {
    report(`access to ${result.rule} was not granted, so it was not added.`);
    return;
  }
  try {
    await ensureBackendCidrs();
    await pushScopeToBackend(result.rules);
    const scopeInput = document.getElementById("scope-input") as HTMLInputElement | null;
    if (scopeInput) scopeInput.value = "";
    toast(`${result.rule} added`, "good");
  } catch (error) {
    scopeView.syncError = message(error);
    report(`the backend did not accept it: ${message(error)}`);
    await releaseUnusedPermissions(patterns, current);
  }
  await refreshScopeView();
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

// ---------------------------------------------------------------------- settings and theme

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
    out.textContent = "The backend URL must start with http:// or https://";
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

type ThemeChoice = "auto" | "light" | "dark";
let theme: ThemeChoice = "auto";

function applyTheme(): void {
  if (theme === "auto") delete document.documentElement.dataset["theme"];
  else document.documentElement.dataset["theme"] = theme;
  byId("theme").title = `Theme: ${theme} (click to change)`;
}

async function cycleTheme(): Promise<void> {
  theme = theme === "auto" ? "light" : theme === "light" ? "dark" : "auto";
  applyTheme();
  try {
    await chrome.storage.local.set({ [THEME_KEY]: theme });
  } catch {
    // cosmetic only
  }
}

// ---------------------------------------------------------------------- tabs and controls

function showTab(name: string): void {
  currentTab = name;
  for (const tab of document.querySelectorAll<HTMLButtonElement>(".tab")) {
    tab.setAttribute("aria-selected", String(tab.dataset["tab"] === name));
  }
  for (const view of document.querySelectorAll<HTMLElement>(".view")) {
    view.hidden = view.dataset["view"] !== name;
  }
  if (name === "scope") void refreshScopeView();
}

function wireControls(): void {
  for (const tab of document.querySelectorAll<HTMLButtonElement>(".tab")) {
    tab.addEventListener("click", () => showTab(tab.dataset["tab"] ?? "live"));
  }
  for (const button of document.querySelectorAll<HTMLButtonElement>(".seg-btn")) {
    button.addEventListener("click", () => {
      reviewUi.filter = (button.dataset["filter"] ?? "pending") as StatusFilter;
      render();
    });
  }
  byId("sort-mode").addEventListener("change", (event) => {
    reviewUi.sort = (event.target as HTMLSelectElement).value as ReviewUi["sort"];
    render();
  });
  for (const [id, detail] of [
    ["view-simple", false],
    ["view-detailed", true],
  ] as const) {
    byId(id).addEventListener("click", () => {
      reviewUi.detail = detail;
      void chrome.storage.local
        .set({ [VIEW_KEY]: detail ? "detailed" : "simple" })
        .catch(() => undefined);
      render();
    });
  }
  const pairInput = byId<HTMLInputElement>("pair-code");
  const pairMsg = byId("pair-msg");
  const settingsPair = (): void =>
    void pairWithCode(pairInput.value, (m) => {
      pairMsg.hidden = m === null;
      pairMsg.textContent = m?.text ?? "";
    });
  byId("pair-btn").addEventListener("click", settingsPair);
  pairInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") settingsPair();
  });
  document.addEventListener("keydown", onKeydown);
  byId("kill").addEventListener("click", () => void onKill());
  byId("rearm").addEventListener("click", () => void onRearm());
  byId("theme").addEventListener("click", () => void cycleTheme());
  byId("reconnect").addEventListener("click", () => client.reconnectNow());
  byId("export-md").addEventListener("click", () => void onExport("markdown"));
  byId("export-json").addEventListener("click", () => void onExport("json"));
  byId("clear-stream").addEventListener("click", () => setState({ ...state, stream: [] }));
  byId<HTMLInputElement>("hide-system").addEventListener("change", (event) => {
    hideSystem = (event.target as HTMLInputElement).checked;
    render();
  });
  byId("scope-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void addScopeRule(byId<HTMLInputElement>("scope-input").value);
  });
  byId("settings-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void onSaveSettings();
  });
}

// ---------------------------------------------------------------------- keyboard

let focusedIndex = -1;

function reviewCardElements(): HTMLElement[] {
  return [...document.querySelectorAll<HTMLElement>("#review-groups .rcard")];
}

function onKeydown(event: KeyboardEvent): void {
  const target = event.target as HTMLElement | null;
  const action = shortcutAction(
    {
      key: event.key,
      ctrl: event.ctrlKey,
      alt: event.altKey,
      meta: event.metaKey,
      repeat: event.repeat,
      targetTag: target?.tagName ?? "",
      editable: Boolean(target?.isContentEditable),
    },
    currentTab,
  );
  if (!action) return;
  if (action === "help") {
    showTab("help");
    event.preventDefault();
    return;
  }
  const cards = reviewCardElements();
  const active = cards.indexOf(document.activeElement as HTMLElement);
  if (action === "next" || action === "previous") {
    focusedIndex = stepFocus(active >= 0 ? active : focusedIndex, cards.length, action === "next" ? 1 : -1);
    const el = cards[focusedIndex];
    if (el) {
      el.focus();
      el.scrollIntoView({ block: "nearest" });
      event.preventDefault();
    }
    return;
  }
  // approve / reject act only on a card that has keyboard focus, one decision per key press
  const el = active >= 0 ? cards[active] : undefined;
  const card = el ? state.cards[el.dataset["finding"] ?? ""] : undefined;
  if (card && card.status === "pending" && reviewUi.canDecide) {
    onDecision(card, action);
    event.preventDefault();
  }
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
    const stored = await chrome.storage.local.get(THEME_KEY);
    const value = stored[THEME_KEY];
    theme = value === "light" || value === "dark" ? value : "auto";
  } catch {
    theme = "auto";
  }
  applyTheme();
  try {
    const stored = await chrome.storage.local.get([VIEW_KEY, WIZARD_KEY]);
    reviewUi.detail = stored[VIEW_KEY] === "detailed";
    wizardDismissed = stored[WIZARD_KEY] === true;
  } catch {
    // preferences are cosmetic
  }

  settings = await loadSettings();
  fillSettings();
  const halt = await killSwitch.load();
  killSwitch.subscribe(onHaltChanged); // after load(): opening a halted panel is not a new halt
  state = { ...state, halted: halt, conn: halt.halted ? { status: "halted", detail: "Kill switch pressed" } : state.conn };
  render();
  await refreshScopeView();

  if (halt.halted) return; // stays halted until the user re-arms
  if (!settings.apiToken) {
    setState({ ...state, conn: { status: "unauthorized", detail: friendlyError("not_paired") } });
    return; // the Getting started card on the Live tab asks for the pairing code
  }
  client.start();
}

void main();

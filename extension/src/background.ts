// Service worker: passive, in-scope telemetry capture and the kill switch's capture side.
//
// Chrome suspends MV3 service workers after ~30 s without events, so nothing long-lived lives here
// (the WebSocket is in the side panel, see sidepanel/connection.ts). What lives here:
//
//  * chrome.webRequest listeners, OBSERVE ONLY: no `webRequestBlocking`, no redirects, no header
//    modification. They are registered synchronously at start-up (an MV3 requirement for events to
//    wake the worker) but ignore everything until the kill-switch state has been read and says
//    "armed" (fail closed), and everything that is not in the user's scope is dropped on the spot.
//  * After a page finishes loading, two read-only injections collect DOM markers and a few library
//    version globals (page/inject.ts). Both need the host permission the user granted for that
//    scope domain; without it the page is reported with headers and script URLs only.
//  * The kill switch: halt() removes the listeners and clears every in-memory record. The halted
//    state is persisted (shared/killswitch.ts), so a worker restart cannot re-arm capture.

import { CaptureController, type HeadersEvent, type ListenerPort, type RequestEvent } from "./capture/capture";
import { PENDING_KEY, SCOPE_KEY, loadScope, parseScope } from "./shared/config";
import { badgeFor } from "./sidepanel/chrome-ui";
import { KILL_SWITCH_KEY, KillSwitch, chromeStateStore } from "./shared/killswitch";
import type { RuntimeMessage } from "./shared/protocol";
import type { RawHeader } from "./shared/redact";
import { readDomSnapshot, readPageGlobals, type PageSnapshot } from "./page/inject";
import type { TelemetryPayload } from "./shared/telemetry";

const PAGE_READ_TIMEOUT_MS = 3_000;
const URL_FILTER = ["http://*/*", "https://*/*"]; // a filter, not a permission: delivery is limited
// to the hosts the user granted (optional_host_permissions) and then to the scope list below.

// ---------------------------------------------------------------------- listener port

// Listeners return undefined: they never answer with a BlockingResponse.
function headersListener(
  details: chrome.webRequest.OnHeadersReceivedDetails,
): chrome.webRequest.BlockingResponse | undefined {
  port.handlers?.onHeaders({
    tabId: details.tabId,
    type: details.type,
    url: details.url,
    statusCode: details.statusCode,
    ip: (details as { ip?: string }).ip,
    responseHeaders: details.responseHeaders as RawHeader[] | undefined,
  } satisfies HeadersEvent);
  return undefined;
}

function requestListener(
  details: chrome.webRequest.OnBeforeRequestDetails,
): chrome.webRequest.BlockingResponse | undefined {
  port.handlers?.onRequest({
    tabId: details.tabId,
    type: details.type,
    url: details.url,
  } satisfies RequestEvent);
  return undefined;
}

const port: ListenerPort & { handlers: Parameters<ListenerPort["attach"]>[0] | null } = {
  handlers: null,
  attach(handlers) {
    this.handlers = handlers;
    // No "blocking" in extraInfoSpec anywhere. "extraHeaders" is only needed so that Set-Cookie is
    // visible to read cookie NAMES; the values are discarded in shared/redact.ts.
    chrome.webRequest.onHeadersReceived.addListener(
      headersListener,
      { urls: URL_FILTER, types: ["main_frame"] },
      ["responseHeaders", "extraHeaders"],
    );
    chrome.webRequest.onBeforeRequest.addListener(requestListener, {
      urls: URL_FILTER,
      types: ["script"],
    });
  },
  detach() {
    chrome.webRequest.onHeadersReceived.removeListener(headersListener);
    chrome.webRequest.onBeforeRequest.removeListener(requestListener);
    this.handlers = null;
  },
};

// ---------------------------------------------------------------------- controller + kill switch

const killSwitch = new KillSwitch(chromeStateStore());
const controller = new CaptureController(port, {
  emit: deliverToPanel,
});

async function deliverToPanel(telemetry: TelemetryPayload): Promise<boolean> {
  try {
    const reply = (await chrome.runtime.sendMessage({
      type: "td.telemetry",
      telemetry,
    } satisfies RuntimeMessage)) as { ok?: boolean } | undefined;
    return reply?.ok === true;
  } catch {
    return false; // no panel is open: the controller keeps it buffered
  }
}

// Registered synchronously, as MV3 requires; `armed` stays false until the state has been read.
controller.attachListeners();

killSwitch.subscribe((state) => {
  if (state.halted) controller.halt();
  else void loadScope().then((scope) => controller.arm(scope.domains));
});

// load() notifies the subscriber above: halted -> controller.halt(), armed -> controller.arm().
void killSwitch.load();

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  const halt = changes[KILL_SWITCH_KEY];
  if (halt) killSwitch.applyExternal(halt.newValue);
  const scope = changes[SCOPE_KEY];
  if (scope && controller.isArmed) controller.setScope(parseScope(scope.newValue).domains);
});

// ---------------------------------------------------------------------- toolbar badge

/** Pending findings (written by the panel) or a distinct HALTED state, on the toolbar icon. */
async function updateBadge(): Promise<void> {
  try {
    const stored = await chrome.storage.local.get(PENDING_KEY);
    const pending = typeof stored[PENDING_KEY] === "number" ? (stored[PENDING_KEY] as number) : 0;
    const badge = badgeFor(pending, killSwitch.isLoaded && killSwitch.isHalted());
    await chrome.action.setBadgeText({ text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ color: badge.color });
    await chrome.action.setBadgeTextColor({ color: "#ffffff" });
    await chrome.action.setTitle({ title: badge.title });
  } catch {
    // the badge is cosmetic
  }
}

killSwitch.subscribe(() => void updateBadge());
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && PENDING_KEY in changes) void updateBadge();
});
chrome.runtime.onStartup.addListener(() => void updateBadge());
chrome.runtime.onInstalled.addListener(() => void updateBadge());
void updateBadge();

// ---------------------------------------------------------------------- reading the page

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T | null> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      () => {
        clearTimeout(timer);
        resolve(null);
      },
    );
  });
}

async function readPage(tabId: number, url: string): Promise<void> {
  const [dom, globals] = await Promise.all([
    withTimeout(
      chrome.scripting.executeScript({ target: { tabId }, func: readDomSnapshot }),
      PAGE_READ_TIMEOUT_MS,
    ),
    withTimeout(
      chrome.scripting.executeScript({ target: { tabId }, world: "MAIN", func: readPageGlobals }),
      PAGE_READ_TIMEOUT_MS,
    ),
  ]);
  const snapshot = (dom?.[0]?.result ?? null) as PageSnapshot | null;
  const globalValues = (globals?.[0]?.result ?? null) as Record<string, unknown> | null;
  if (snapshot === null && globalValues === null) {
    controller.finishWithoutPage(tabId); // no permission or a blocked page: headers and scripts only
  } else {
    controller.pageRead(tabId, url, snapshot, globalValues);
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !controller.isArmed || !controller.hasRecord(tabId)) return;
  // tab.url is only filled in when the host permission was granted; fall back to the page we saw.
  void readPage(tabId, tab.url || controller.recordUrl(tabId) || "");
});

chrome.tabs.onRemoved.addListener((tabId) => controller.forgetTab(tabId));

// ---------------------------------------------------------------------- messages from the panel

chrome.runtime.onMessage.addListener((message: RuntimeMessage, sender, sendResponse) => {
  // Only our own extension pages (the side panel) may ask; content of web pages never reaches here.
  if (sender.id !== chrome.runtime.id || sender.tab) return false;
  if (message?.type === "td.getBuffered") {
    sendResponse({ telemetry: killSwitch.isHalted() ? [] : controller.drainBuffered() });
    return false;
  }
  if (message?.type === "td.state") {
    sendResponse({
      halted: killSwitch.isHalted(),
      armed: controller.isArmed,
      listeners: controller.listenersAttached,
      scope: [...controller.scope],
    });
    return false;
  }
  return false;
});

// ---------------------------------------------------------------------- side panel behaviour

// Clicking the toolbar icon opens the side panel. Done declaratively; no onClicked handler needed.
async function enableOpenOnActionClick(): Promise<void> {
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  } catch (error) {
    console.error("[ThreatDrishtiAI] could not set side panel behavior", error);
  }
}

chrome.runtime.onInstalled.addListener(() => void enableOpenOnActionClick());
chrome.runtime.onStartup.addListener(() => void enableOpenOnActionClick());
void enableOpenOnActionClick();

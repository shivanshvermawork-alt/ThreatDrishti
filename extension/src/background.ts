// Service worker. Intentionally tiny: Chrome suspends MV3 service workers after ~30 s of
// inactivity, so nothing long-lived (such as the WebSocket) may live here. See sidepanel/connection.ts.

// Clicking the toolbar icon opens the side panel. Done declaratively; no onClicked handler needed.
async function enableOpenOnActionClick(): Promise<void> {
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  } catch (error) {
    console.error("[ThreatDrishtiAI] could not set side panel behavior", error);
  }
}

chrome.runtime.onInstalled.addListener(() => {
  void enableOpenOnActionClick();
});
chrome.runtime.onStartup.addListener(() => {
  void enableOpenOnActionClick();
});
void enableOpenOnActionClick();

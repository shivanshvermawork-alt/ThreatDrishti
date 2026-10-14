// Extension settings. Defaults point at the local backend; chrome.storage.local may override them
// (no UI yet - set `settings` from the side-panel DevTools console if you run the backend elsewhere).
// If you change the host/port you must also update host_permissions and the CSP connect-src in
// manifest.json, which deliberately only allow localhost:8000.

export interface Settings {
  backendUrl: string; // http(s) base URL of the FastAPI backend
  projectId: string;
}

export const DEFAULT_SETTINGS: Settings = {
  backendUrl: "http://localhost:8000",
  projectId: "default",
};

export const CLIENT_NAME = "threatdrishti-extension";

export async function loadSettings(): Promise<Settings> {
  try {
    const stored = await chrome.storage.local.get("settings");
    const value = stored["settings"] as Partial<Settings> | undefined;
    return {
      backendUrl: value?.backendUrl?.replace(/\/+$/, "") || DEFAULT_SETTINGS.backendUrl,
      projectId: value?.projectId || DEFAULT_SETTINGS.projectId,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function toWebSocketUrl(httpBase: string, path: string): string {
  const url = new URL(path, httpBase);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}

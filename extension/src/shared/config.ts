// Extension settings and scope, kept in chrome.storage.local.
//
// Defaults point at the local backend. If you change the host/port you must also update
// host_permissions and the CSP connect-src in manifest.json, which deliberately only allow
// localhost:8000 / 127.0.0.1:8000.

export interface Settings {
  backendUrl: string; // http(s) base URL of the FastAPI backend
  projectId: string;
  apiToken: string; // the REST pairing token (see README, "Pairing"); empty until the user pastes it
}

export const DEFAULT_SETTINGS: Settings = {
  backendUrl: "http://localhost:8000",
  projectId: "default",
  apiToken: "",
};

export const CLIENT_NAME = "threatdrishti-extension";
export const SETTINGS_KEY = "settings";
export const SCOPE_KEY = "scope";
export const THEME_KEY = "theme";
export const VIEW_KEY = "viewMode";
export const WIZARD_KEY = "wizardDismissed";
export const PENDING_KEY = "pendingCount";

export interface StoredScope {
  domains: string[];
  syncedAt: string | null; // when the backend last accepted this list
}

export function parseSettings(value: unknown): Settings {
  const v = (typeof value === "object" && value !== null ? value : {}) as Partial<Settings>;
  return {
    backendUrl:
      typeof v.backendUrl === "string" && v.backendUrl.trim()
        ? v.backendUrl.trim().replace(/\/+$/, "")
        : DEFAULT_SETTINGS.backendUrl,
    projectId:
      typeof v.projectId === "string" && v.projectId.trim()
        ? v.projectId.trim()
        : DEFAULT_SETTINGS.projectId,
    apiToken: typeof v.apiToken === "string" ? v.apiToken.trim() : "",
  };
}

export function parseScope(value: unknown): StoredScope {
  const v = (typeof value === "object" && value !== null ? value : {}) as Partial<StoredScope>;
  const domains = Array.isArray(v.domains)
    ? v.domains.filter((d): d is string => typeof d === "string")
    : [];
  return { domains, syncedAt: typeof v.syncedAt === "string" ? v.syncedAt : null };
}

export async function loadSettings(): Promise<Settings> {
  try {
    const stored = await chrome.storage.local.get(SETTINGS_KEY);
    return parseSettings(stored[SETTINGS_KEY]);
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export async function saveSettings(settings: Settings): Promise<void> {
  await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
}

export async function loadScope(): Promise<StoredScope> {
  try {
    const stored = await chrome.storage.local.get(SCOPE_KEY);
    return parseScope(stored[SCOPE_KEY]);
  } catch {
    return { domains: [], syncedAt: null };
  }
}

export async function saveScope(scope: StoredScope): Promise<void> {
  await chrome.storage.local.set({ [SCOPE_KEY]: scope });
}

export function toWebSocketUrl(httpBase: string, path: string): string {
  const url = new URL(path, httpBase);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}

// REST client for the backend. Every call carries the pairing token (Authorization: Bearer ...).
// The backend answers 401 without it; there is no unauthenticated endpoint except /health.

import type { Settings } from "../shared/config";
import type { ReviewCardPayload, SessionResponse } from "../shared/protocol";
import type { ComparisonData } from "./grounding";

const TIMEOUT_MS = 8_000;

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export interface ProjectResponse {
  id: string;
  name: string;
  scope: { allowed_domains: string[]; allowed_cidrs: string[] };
}

async function request(settings: Settings, path: string, init: RequestInit = {}): Promise<Response> {
  if (!settings.apiToken) {
    throw new ApiError(401, "No pairing token set. Open Settings and paste it.");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(`${settings.backendUrl}${path}`, {
      ...init,
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${settings.apiToken}`,
        ...(init.body ? { "Content-Type": "application/json" } : {}),
        ...(init.headers ?? {}),
      },
      signal: controller.signal,
    });
    if (response.ok) return response;
    throw new ApiError(response.status, await errorMessage(response));
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new ApiError(0, "The backend did not answer in time.");
    }
    throw new ApiError(0, "The backend is unreachable.");
  } finally {
    clearTimeout(timer);
  }
}

async function errorMessage(response: Response): Promise<string> {
  if (response.status === 401) {
    return "The backend rejected the pairing token. Check Settings.";
  }
  if (response.status === 403) return "The token is not valid for this project.";
  try {
    const body = (await response.json()) as { detail?: unknown };
    const detail = body.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      // FastAPI validation errors: surface the first reason only (never the offending input)
      const first = detail[0] as { msg?: string } | undefined;
      return (first?.msg ?? "Validation failed").replace(/^Value error, /, "");
    }
  } catch {
    // not JSON
  }
  return `The backend answered HTTP ${response.status}.`;
}

export interface PairResult {
  token: string;
  expires_at: string;
}

export class PairError extends Error {
  constructor(
    readonly status: number,
    readonly reason: string | undefined,
  ) {
    super(`pairing failed (${status}${reason ? `, ${reason}` : ""})`);
    this.name = "PairError";
  }
}

/** Exchange the one-time code for a device token. No credentials yet; the browser adds the extension Origin. */
export async function redeemPairing(backendUrl: string, code: string): Promise<PairResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(`${backendUrl}/api/pair/redeem`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ code }),
      signal: controller.signal,
    });
    if (response.ok) return (await response.json()) as PairResult;
    let reason: string | undefined;
    try {
      reason = ((await response.json()) as { reason?: string }).reason;
    } catch {
      // not JSON
    }
    throw new PairError(response.status, reason);
  } catch (error) {
    if (error instanceof PairError) throw error;
    throw new PairError(0, undefined); // unreachable or timed out
  } finally {
    clearTimeout(timer);
  }
}

export async function createSession(settings: Settings): Promise<SessionResponse> {
  const response = await request(settings, "/api/session", {
    method: "POST",
    body: JSON.stringify({ project_id: settings.projectId }),
  });
  return (await response.json()) as SessionResponse;
}

export async function getProject(settings: Settings): Promise<ProjectResponse> {
  const response = await request(settings, `/api/projects/${encodeURIComponent(settings.projectId)}`);
  return (await response.json()) as ProjectResponse;
}

export async function putScope(
  settings: Settings,
  domains: string[],
  cidrs: string[],
): Promise<ProjectResponse> {
  const response = await request(
    settings,
    `/api/projects/${encodeURIComponent(settings.projectId)}/scope`,
    { method: "PUT", body: JSON.stringify({ allowed_domains: domains, allowed_cidrs: cidrs }) },
  );
  return (await response.json()) as ProjectResponse;
}

export async function listFindings(settings: Settings): Promise<ReviewCardPayload[]> {
  const response = await request(
    settings,
    `/api/projects/${encodeURIComponent(settings.projectId)}/findings`,
  );
  const body = (await response.json()) as { findings?: ReviewCardPayload[] };
  return body.findings ?? [];
}

export async function getComparison(settings: Settings): Promise<ComparisonData> {
  const response = await request(settings, "/api/comparison");
  return (await response.json()) as ComparisonData;
}

export type ExportFormat = "markdown" | "json";

export async function exportAdvisories(
  settings: Settings,
  format: ExportFormat,
): Promise<{ blob: Blob; filename: string }> {
  const response = await request(
    settings,
    `/api/projects/${encodeURIComponent(settings.projectId)}/export?format=${format}`,
    { headers: { Accept: format === "json" ? "application/json" : "text/markdown" } },
  );
  const blob = await response.blob();
  const stem = `threatdrishti-advisories-${settings.projectId.replace(/[^\w.-]/g, "_")}`;
  return { blob, filename: `${stem}.${format === "json" ? "json" : "md"}` };
}

// Telemetry builder: one in-scope page load -> the `telemetry` payload of docs/SPEC.md section 3.3.
// The shape is identical to evaluation/fixtures/<target>/telemetry.json (payload object):
//   url, status_code, headers, script_urls, dom_markers, cookie_names, remote_ip, captured_at

import {
  LIMITS,
  buildHeaders,
  cleanRemoteIp,
  cleanText,
  cookieNamesFromHeaders,
  redactUrl,
  type RawHeader,
} from "./redact";

export interface TelemetryPayload {
  url: string;
  status_code?: number;
  headers: Record<string, string>;
  script_urls: string[];
  dom_markers: string[];
  cookie_names: string[];
  remote_ip?: string;
  captured_at: string;
}

/** What the capture listeners collect for one page load, before redaction. */
export interface PageRecord {
  tabId: number;
  url: string;
  statusCode?: number;
  remoteIp?: string;
  rawHeaders: RawHeader[];
  scriptUrls: string[];
  domMarkers: string[];
  startedAt: number;
}

export const TELEMETRY_KEYS = [
  "url",
  "status_code",
  "headers",
  "script_urls",
  "dom_markers",
  "cookie_names",
  "remote_ip",
  "captured_at",
] as const;

/** Redact, cap and shape a page record. Returns null when the page URL is not http(s). */
export function buildTelemetry(record: PageRecord, now: Date = new Date()): TelemetryPayload | null {
  const url = redactUrl(record.url, LIMITS.pageUrl);
  if (!url) return null;
  // Page URLs never keep query parameters: the version-parameter exception is for script URLs only.
  const pageUrl = url.split("?", 1)[0] ?? url;

  const scripts: string[] = [];
  for (const raw of record.scriptUrls) {
    const cleaned = redactUrl(raw);
    if (cleaned && !scripts.includes(cleaned)) scripts.push(cleaned);
    if (scripts.length >= LIMITS.scriptUrls) break;
  }

  const payload: TelemetryPayload = {
    url: pageUrl,
    headers: buildHeaders(record.rawHeaders),
    script_urls: scripts,
    dom_markers: record.domMarkers
      .map((m) => cleanText(m, LIMITS.domMarker))
      .filter((m, i, all) => m.length > 0 && all.indexOf(m) === i)
      .slice(0, LIMITS.domMarkers),
    cookie_names: cookieNamesFromHeaders(record.rawHeaders),
    captured_at: now.toISOString(),
  };
  if (record.statusCode !== undefined && record.statusCode >= 100 && record.statusCode <= 599) {
    payload.status_code = record.statusCode;
  }
  const ip = cleanRemoteIp(record.remoteIp);
  if (ip) payload.remote_ip = ip;
  return payload;
}

/** Cheap structural check used by tests and before sending: right keys, right types, within caps. */
export function isValidTelemetry(value: unknown): value is TelemetryPayload {
  if (typeof value !== "object" || value === null) return false;
  const t = value as Record<string, unknown>;
  const allowed = new Set<string>(TELEMETRY_KEYS);
  if (Object.keys(t).some((key) => !allowed.has(key))) return false;
  const isStrings = (v: unknown, max: number): boolean =>
    Array.isArray(v) && v.length <= max && v.every((item) => typeof item === "string");
  return (
    typeof t.url === "string" &&
    t.url.length > 0 &&
    (t.status_code === undefined || Number.isInteger(t.status_code)) &&
    typeof t.headers === "object" &&
    t.headers !== null &&
    Object.values(t.headers as object).every((v) => typeof v === "string") &&
    isStrings(t.script_urls, 200) &&
    isStrings(t.dom_markers, 200) &&
    isStrings(t.cookie_names, 100) &&
    (t.remote_ip === undefined || typeof t.remote_ip === "string") &&
    typeof t.captured_at === "string"
  );
}

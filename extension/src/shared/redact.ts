// Redaction: everything that leaves the browser passes through here first.
//
// Rules (docs/SPEC.md section 9.2, extension side):
//  * cookie VALUES are never read into the output: only the cookie names from Set-Cookie;
//  * only allow-listed response headers are kept (Authorization, Set-Cookie, Cookie and any custom
//    header are simply not on the list);
//  * URLs lose credentials, fragments and query strings; the only query parameters that survive are
//    version-looking values of `ver`, `v` and `version` (WordPress style `?ver=3.4.1`);
//  * counts and lengths are capped.

import allowlist from "./header-allowlist.json";

export const HEADER_ALLOWLIST: ReadonlySet<string> = new Set(
  allowlist.headers.map((name) => name.toLowerCase()),
);

export const LIMITS = {
  headers: 40,
  headerName: 64,
  headerValue: 300,
  scriptUrls: 100,
  scriptUrl: 400,
  pageUrl: 500,
  domMarkers: 60,
  domMarker: 200,
  cookieNames: 30,
  cookieName: 64,
} as const;

const VERSION_PARAMS = new Set(["ver", "v", "version"]);
const VERSION_VALUE = /^\d+(?:\.\d+){0,3}(?:[-.][A-Za-z0-9]{1,10})?$/;
const COOKIE_NAME = /^[A-Za-z0-9_.\-%]{1,64}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;

export interface RawHeader {
  name: string;
  value?: string;
}

export function cleanText(value: string, max: number): string {
  const cleaned = value.replace(CONTROL_CHARS, "");
  return cleaned.length > max ? cleaned.slice(0, max) : cleaned;
}

/** http(s) URL without credentials, fragment or query (version-looking `ver=` kept). Null if not http(s). */
export function redactUrl(raw: string, max: number = LIMITS.scriptUrl): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  url.username = "";
  url.password = "";
  url.hash = "";
  const kept = new URLSearchParams();
  for (const [key, value] of url.searchParams) {
    if (VERSION_PARAMS.has(key.toLowerCase()) && VERSION_VALUE.test(value)) kept.append(key, value);
  }
  url.search = kept.toString();
  return cleanText(url.toString(), max);
}

/** Remove query strings and credentials from URLs that appear inside a header value (Link:, Via:). */
export function redactUrlsInText(text: string): string {
  return text
    .replace(/(https?:\/\/)[^\s/@<>"';,]+@/gi, "$1")
    .replace(/\?[^\s<>"';,]*/g, "");
}

/** Keep allow-listed headers only; lower-cased names, values cleaned and capped, at most N headers. */
export function buildHeaders(raw: readonly RawHeader[]): Record<string, string> {
  const out: Record<string, string> = {};
  let count = 0;
  for (const header of raw) {
    const name = (header.name ?? "").toLowerCase().trim();
    if (!HEADER_ALLOWLIST.has(name) || header.value === undefined) continue;
    const value = cleanText(redactUrlsInText(String(header.value)), LIMITS.headerValue).trim();
    if (!value) continue;
    if (name in out) {
      const joined = `${out[name]}, ${value}`;
      out[name] = joined.length > LIMITS.headerValue ? joined.slice(0, LIMITS.headerValue) : joined;
      continue;
    }
    if (count >= LIMITS.headers) break;
    out[name] = value;
    count += 1;
  }
  return out;
}

/**
 * Cookie NAMES from Set-Cookie headers. The value part (everything after the first "=") is never
 * stored, and a name that does not look like a cookie name is dropped.
 */
export function cookieNamesFromHeaders(raw: readonly RawHeader[]): string[] {
  const names = new Set<string>();
  for (const header of raw) {
    if ((header.name ?? "").toLowerCase() !== "set-cookie" || !header.value) continue;
    const first = header.value.split(";", 1)[0] ?? "";
    const eq = first.indexOf("=");
    const name = (eq === -1 ? first : first.slice(0, eq)).trim();
    if (COOKIE_NAME.test(name) && names.size < LIMITS.cookieNames) names.add(name);
  }
  return [...names];
}

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9A-Fa-f:.]{2,45}$/;

/** `details.ip` from webRequest, only if it looks like an IP literal. */
export function cleanRemoteIp(ip: string | undefined | null): string | undefined {
  if (!ip) return undefined;
  const candidate = ip.trim();
  if (IPV4.test(candidate)) {
    return candidate.split(".").every((part) => Number(part) <= 255) ? candidate : undefined;
  }
  return candidate.includes(":") && IPV6.test(candidate) ? candidate : undefined;
}

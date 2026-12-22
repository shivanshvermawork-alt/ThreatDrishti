// Scope rules in the extension. The backend (backend/app/scope.py) is the final authority and
// re-validates every rule and every telemetry URL; this module exists so that obviously wrong input
// is refused early, and so capture is limited to the user's scope before anything is stored.
//
// Semantics mirror docs/SPEC.md section 9.1:
//   example.com    matches example.com and every subdomain
//   *.example.com  matches subdomains only (not the apex)

export const MAX_RULES = 50;

export type RuleResult = { ok: true; rule: string } | { ok: false; error: string };

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/**
 * Turn what the user typed into a canonical rule, or explain why it is refused.
 * Refused: empty input, `*`, single-label rules such as `com` or `*.com` (a whole TLD), IP
 * addresses and ranges (`10.0.0.0/8`), anything with a path, port or userinfo that is not a plain
 * pasted URL, and malformed DNS labels.
 */
export function normalizeDomainInput(input: string): RuleResult {
  let text = (input ?? "").trim().toLowerCase();
  if (!text) return { ok: false, error: "Enter a domain such as example.com." };
  if (text === "*" || /^\*+$/.test(text)) {
    return { ok: false, error: "A bare wildcard would put every site in scope." };
  }
  if (/\s/.test(text)) return { ok: false, error: "Domains cannot contain spaces." };
  if (text.includes("/") && !/^https?:\/\//.test(text)) {
    return { ok: false, error: "IP ranges and paths are not accepted here; enter a domain name." };
  }

  let wildcard = false;
  if (text.startsWith("*.")) {
    wildcard = true;
    text = text.slice(2);
  }
  if (/^https?:\/\//.test(text)) {
    if (wildcard) return { ok: false, error: "Use either a URL or a wildcard, not both." };
    try {
      const parsed = new URL(text);
      if (parsed.username || parsed.password) {
        return { ok: false, error: "Credentials in a URL are not allowed." };
      }
      text = parsed.hostname;
    } catch {
      return { ok: false, error: "That does not look like a valid URL." };
    }
  } else if (/[:@?#\\%]/.test(text) && !text.startsWith("[")) {
    return { ok: false, error: "Enter only a host name (no port, credentials or query)." };
  }

  if (text.startsWith("[") || text.includes(":")) {
    return { ok: false, error: "IP addresses are not accepted here; enter a domain name." };
  }
  if (text.endsWith(".")) text = text.slice(0, -1);
  if (!text) return { ok: false, error: "Enter a domain such as example.com." };
  if (IPV4.test(text) || /^[0-9.]+$/.test(text)) {
    return { ok: false, error: "IP addresses and ranges are not accepted here; enter a domain name." };
  }

  let host: string;
  try {
    host = new URL(`http://${text}`).hostname; // IDN -> punycode, like the backend
  } catch {
    return { ok: false, error: "That is not a valid host name." };
  }
  if (!host || host.length > 253) return { ok: false, error: "That is not a valid host name." };
  const labels = host.split(".");
  if (!labels.every((label) => LABEL.test(label))) {
    return { ok: false, error: "That is not a valid host name." };
  }
  if (labels.length < 2 && host !== "localhost") {
    return {
      ok: false,
      error: "Single-label rules such as 'com' or '*.com' would cover a whole top-level domain.",
    };
  }
  return { ok: true, rule: wildcard ? `*.${host}` : host };
}

/** Add a rule to a list: normalised, de-duplicated, capped. */
export function addRule(
  rules: readonly string[],
  input: string,
): { ok: true; rules: string[]; rule: string } | { ok: false; error: string } {
  const result = normalizeDomainInput(input);
  if (!result.ok) return result;
  if (rules.includes(result.rule)) {
    return { ok: false, error: `${result.rule} is already in scope.` };
  }
  if (rules.length >= MAX_RULES) {
    return { ok: false, error: `At most ${MAX_RULES} rules are allowed.` };
  }
  return { ok: true, rules: [...rules, result.rule], rule: result.rule };
}

export function removeRule(rules: readonly string[], rule: string): string[] {
  return rules.filter((item) => item !== rule);
}

export function hostOf(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.hostname.toLowerCase().replace(/\.$/, "") || null;
  } catch {
    return null;
  }
}

/** Same matching rule as the backend: whole DNS labels, wildcard excludes the apex. */
export function isHostInScope(host: string, rules: readonly string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (!h) return false;
  return rules.some((rule) =>
    rule.startsWith("*.") ? h.endsWith(rule.slice(1)) : h === rule || h.endsWith(`.${rule}`),
  );
}

export function isUrlInScope(url: string, rules: readonly string[]): boolean {
  const host = hostOf(url);
  return host !== null && isHostInScope(host, rules);
}

/**
 * Chrome match patterns to request as optional host permissions for these rules. A rule covers the
 * apex and its subdomains, so both ride on `*.example.com`; a single-label host (localhost) gets
 * an exact pattern. Never `<all_urls>`.
 */
export function originPatternsFor(rules: readonly string[]): string[] {
  const patterns = new Set<string>();
  for (const rule of rules) {
    const base = rule.startsWith("*.") ? rule.slice(2) : rule;
    const hostPart = base.includes(".") ? `*.${base}` : base;
    patterns.add(`http://${hostPart}/*`);
    patterns.add(`https://${hostPart}/*`);
  }
  return [...patterns].sort();
}

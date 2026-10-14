// Fake `chrome` APIs, fetch and WebSocket for previewing the side panel in a normal tab.
// Query parameters: ?empty=1 (no cards), ?halted=1, ?notoken=1, ?theme=dark|light.
(() => {
  const params = new URLSearchParams(location.search);
  const store = {
    settings: { backendUrl: "http://localhost:8000", projectId: "default", apiToken: params.has("notoken") ? "" : "preview-token-0123456789abcdef" },
    scope: { domains: ["t1.staging.example.test", "*.staging.example.org"], syncedAt: new Date().toISOString() },
    theme: params.get("theme") ?? "auto",
  };
  if (params.has("halted")) store.killSwitch = { halted: true, at: new Date().toISOString(), reason: "kill switch pressed" };
  const listeners = [];
  window.chrome = {
    runtime: {
      id: "preview",
      getManifest: () => ({ version: "0.2.0" }),
      onMessage: { addListener() {} },
      sendMessage: async () => ({ telemetry: [] }),
    },
    storage: {
      local: {
        get: async (key) => (typeof key === "string" ? { [key]: store[key] } : { ...store }),
        set: async (values) => { for (const [k, v] of Object.entries(values)) { const old = store[k]; store[k] = v; listeners.forEach((l) => l({ [k]: { oldValue: old, newValue: v } }, "local")); } },
      },
      onChanged: { addListener: (l) => listeners.push(l) },
    },
    permissions: { contains: async () => true, request: async () => true, remove: async () => true },
  };

  const SEV = ["critical", "high", "medium", "low"];
  const cards = [];
  for (let i = 0; i < 40; i += 1) {
    const sev = i < 3 ? "critical" : i < 18 ? "high" : i < 36 ? "medium" : "low";
    const score = sev === "critical" ? 9.8 - i * 0.1 : sev === "high" ? 8.8 - (i % 12) * 0.1 : sev === "medium" ? 6.5 - (i % 10) * 0.1 : 3.7;
    const id = `CVE-2021-${String(41773 + i)}`;
    cards.push({
      finding_id: `f${i}`, title: `Apache HTTP Server 2.4.49: ${id}`, severity: sev, cve_id: id,
      cvss_v3_score: Math.round(score * 10) / 10, confidence: i % 9 === 8 ? 0.6 : 0.8, below_threshold: i % 9 === 8,
      confidence_breakdown: {}, technology: "Apache HTTP Server", version: "2.4.49", status: i === 1 ? "approved" : i === 5 ? "rejected" : "pending",
      matched_rule: { criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", kind: "range", rule_id: 100 + i, summary: i % 2 ? "exact match on cpe:2.3:a:apache:http_server:2.4.49" : "range match on apache http_server (>= 2.4.0; < 2.4.51)", checks: i % 2 ? [{ bound: "version", limit: "2.4.49", satisfied: true }] : [{ bound: "versionStartIncluding", limit: "2.4.0", satisfied: true }, { bound: "versionEndExcluding", limit: "2.4.51", satisfied: true }] },
      fixed_in: i % 2 ? { status: "no_fix_stated", version: "2.4.49", text: "no fixed version stated in NVD; at least newer than 2.4.49" } : { status: "fixed_in", version: "2.4.51", text: "fixed in: 2.4.51 or later" },
      distro_caveat: "Distribution packages often backport security fixes without changing the upstream version number, so the observed version may already be patched even though the upstream range says it is affected.",
      range_bar: { observed: "2.4.49", schematic: "not to scale", text: i % 2 ? "Observed 2.4.49 equals the single affected version 2.4.49." : "Observed 2.4.49 lies in the affected range from 2.4.0 (included) up to 2.4.51 (excluded).", ranges: [i % 2 ? { exact: true, lower: "2.4.49", lower_inclusive: true, upper: "2.4.49", upper_inclusive: true, position: null, text: "exact" } : { exact: false, lower: "2.4.0", lower_inclusive: true, upper: "2.4.51", upper_inclusive: false, position: 0.96, text: "range" }] },
      created_at: new Date(Date.now() - i * 60000).toISOString(),
      risk: { kev: i % 7 === 0 ? { status: "listed", text: "in the CISA KEV catalog (added 2026-10-01) [synthetic demo data]", ransomware: i === 0 ? "Known" : "Unknown" } : { status: "not_listed", text: "not in the CISA KEV catalog as of 2026-10-13" }, epss: i % 5 === 4 ? { status: "no_data", text: "no EPSS data" } : { status: "scored", percentile: Math.max(0.05, 0.99 - i * 0.02), score: 0.1, text: "EPSS demo value" } },
      risk_explainers: { kev: "CISA's Known Exploited Vulnerabilities catalog lists flaws that have been exploited in real attacks.", epss: "EPSS is a statistical estimate of the probability that a flaw will be exploited in the next 30 days; it is an estimate, not a verdict." },
      nvd_data_as_of: "2026-10-14T08:12:00+00:00", target_url: "http://t1.staging.example.test:8080/",
      description: "A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49.\n\nWhy this was flagged: the observed version lies in an affected range. A match means the observed version lies in an affected range, not that the target is exploitable.",
      evidence: [{ kind: "observed", source: "header", detail: "server: Apache/2.4.49 (Unix)", weight: 0.9 }, { kind: "exposure", detail: "a third-party index lists the same product (third-party data)" }],
    });
  }

  function envelope(type, payload) { return JSON.stringify({ type, session_id: "preview-session", seq: ++envelope.n, timestamp: new Date().toISOString(), payload }); }
  envelope.n = 0;

  const realFetch = window.fetch.bind(window);
  window.fetch = async (url, init) => {
    const u = String(url);
    if (!u.startsWith("http://localhost:8000")) return realFetch(url, init);
    const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    if (u.endsWith("/api/pair/redeem")) {
      const code = JSON.parse(init.body).code;
      if (code === "ABCD2345") return json({ token: "device-token-preview-0123456789", token_type: "bearer", expires_at: new Date(Date.now() + 2.6e9).toISOString() });
      return json({ detail: "That code is not right.", reason: "wrong", retry_after: 0 }, 401);
    }
    if (u.endsWith("/api/session")) return json({ token: "t", token_type: "bearer", session_id: "preview-session", project_id: "default", expires_at: new Date(Date.now() + 1.8e6).toISOString(), ttl_seconds: 1800 });
    if (u.endsWith("/findings")) return json({ findings: params.has("empty") ? [] : cards });
    if (u.endsWith("/scope")) { const body = JSON.parse(init.body); return json({ id: "default", name: "Default", scope: { allowed_domains: body.allowed_domains, allowed_cidrs: body.allowed_cidrs }, created_at: new Date().toISOString() }); }
    if (u.includes("/export")) return new Response("# Vulnerability advisories\n", { status: 200 });
    return json({ id: "default", name: "Default", scope: { allowed_domains: store.scope.domains, allowed_cidrs: ["10.20.0.0/24"] }, created_at: new Date().toISOString() });
  };

  class FakeSocket {
    constructor() {
      this.readyState = 0;
      setTimeout(() => { this.readyState = 1; this.onopen && this.onopen(); }, 50);
    }
    send(raw) {
      const msg = JSON.parse(raw);
      if (msg.type === "hello") {
        this.reply("hello_ack", { server_version: "0.2.0", protocol_version: 1, session_id: "preview-session", project_id: "default", heartbeat_interval_s: 20, idle_timeout_s: 90, server_time: new Date().toISOString(), tools: ["fingerprint_technologies", "crt_sh_lookup", "exposure_lookup", "nvd_cve_search"] });
        if (!params.has("idle")) setTimeout(() => this.play(), 400);
      }
      if (msg.type === "review_decision") {
        const c = cards.find((x) => x.finding_id === msg.payload.finding_id);
        if (c) { c.status = msg.payload.decision === "approve" ? "approved" : "rejected"; setTimeout(() => this.reply("review_card", c), 250); }
      }
    }
    reply(type, payload) { this.onmessage && this.onmessage({ data: envelope(type, payload) }); }
    close() { this.readyState = 3; }
    play() {
      const steps = [
        ["agent_status", { state: "started", url: "http://t1.staging.example.test:8080/", max_rounds: 5, provider: "mock" }],
        ["agent_thought", { round: 1, text: "Fingerprint the page first, using only the telemetry the browser already captured." }],
        ["tool_call", { call_id: "c1", round: 1, tool: "fingerprint_technologies", arguments: { url: "http://t1.staging.example.test:8080/" } }],
        ["tool_result", { call_id: "c1", tool: "fingerprint_technologies", status: "ok", result: { technologies: [{ name: "Apache HTTP Server", version: "2.4.49" }], mode: "local" } }],
        ["round_summary", { round: 1, max_rounds: 5, confidence: 0.4, open_hypotheses: 1, tool_calls_used: 1, stop_threshold: 0.8 }],
        ["agent_thought", { round: 2, text: "Apache 2.4.49 was observed in the Server header. Ask NVD which CVEs cover that exact version." }],
        ["tool_call", { call_id: "c2", round: 2, tool: "nvd_cve_search", arguments: { vendor: "apache", product: "http_server", version: "2.4.49" } }],
        ["tool_result", { call_id: "c2", tool: "nvd_cve_search", status: "ok", result: { lookup_status: "ok", total_matches: 88, source: "nvd_local" } }],
        ["round_summary", { round: 2, max_rounds: 5, confidence: 0.8, open_hypotheses: 0, tool_calls_used: 2, stop_threshold: 0.8 }],
        ["agent_thought", { round: 2, text: "[system] Run finished (converged) after 2 round(s): 40 finding(s) for review, 1 candidate CVE id(s) rejected by the gate." }],
        ["agent_status", { state: "finished", status: "completed", stop_reason: "converged", rounds: 2, max_rounds: 5, tool_calls: 2, findings: 40, rejected_candidates: 1, unresolved: [] }],
      ];
      steps.forEach(([type, payload], i) => setTimeout(() => this.reply(type, payload), i * 350));
    }
  }
  window.WebSocket = Object.assign(FakeSocket, { OPEN: 1, CONNECTING: 0, CLOSING: 2, CLOSED: 3 });
})();

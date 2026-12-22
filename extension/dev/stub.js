// Fake `chrome` APIs, fetch and WebSocket for previewing the side panel in a normal tab.
// Query parameters: ?empty=1 (no cards), ?halted=1, ?notoken=1, ?theme=dark|light.
(() => {
  const params = new URLSearchParams(location.search);
  const store = {
    settings: { backendUrl: "http://localhost:8000", projectId: "default", apiToken: params.has("notoken") ? "" : "preview-token-0123456789abcdef" },
    scope: { domains: params.has("noscope") ? [] : ["mystore.example"], syncedAt: new Date().toISOString() },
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
    tabs: { query: async () => [{ id: 1 }], reload: async () => { if (window.__replay) window.__replay(); } },
    permissions: { contains: async () => true, request: async () => true, remove: async () => true },
  };

  // Demo data (synthetic): three programs with flaws, one program whose version is hidden.
  const PROGRAMS = [
    { tech: "Apache HTTP Server", version: "2.4.49", n: 15, fixed: "2.4.51", kevCount: 2, lower: "2.4.0", upper: "2.4.51", first: 41773 },
    { tech: "jQuery", version: "3.4.1", n: 2, fixed: "3.5.0", kevCount: 0, lower: "1.2.0", upper: "3.5.0", first: 11022 },
    { tech: "Bootstrap", version: "3.3.7", n: 23, fixed: "3.4.1", kevCount: 0, lower: "3.0.0", upper: "3.4.1", first: 14040 },
  ];
  const TEXTS = [
    "A mistake in how the server reads web addresses lets a request reach files outside the website folder.",
    "A crafted request can make the server run attacker-supplied commands.",
    "Specially made requests can crash the server process.",
    "A script injected into a page can read data it should not.",
  ];
  const cards = [];
  let idx = 0;
  PROGRAMS.forEach((prog, pi) => {
    for (let i = 0; i < prog.n; i += 1, idx += 1) {
      const listed = i < prog.kevCount;
      const sev = listed ? (i === 0 ? "high" : "critical") : i < Math.ceil(prog.n * 0.3) ? "high" : i < prog.n * 0.6 ? "medium" : "low";
      const score = listed ? (i === 0 ? 7.5 : 9.8) : sev === "high" ? 7.5 - i * 0.05 : sev === "medium" ? 5.3 : 3.7;
      const id = `CVE-2021-${String(prog.first + i)}`;
      cards.push({
        finding_id: `f${idx}`, title: `${prog.tech} ${prog.version}: ${id}`, severity: sev, cve_id: id,
        cvss_v3_score: Math.round(score * 10) / 10, confidence: 0.85, below_threshold: false,
        confidence_breakdown: {}, technology: prog.tech, version: prog.version, status: "pending",
        matched_rule: { criteria: "cpe", kind: "range", rule_id: 100 + idx, summary: `range match (>= ${prog.lower}; < ${prog.upper})`, checks: [{ bound: "versionStartIncluding", limit: prog.lower, satisfied: true }, { bound: "versionEndExcluding", limit: prog.upper, satisfied: true }] },
        fixed_in: { status: "fixed_in", version: prog.fixed, text: `fixed in: ${prog.fixed} or later` },
        distro_caveat: "Distribution packages often backport security fixes.",
        range_bar: { observed: prog.version, schematic: "not to scale", text: `Observed ${prog.version} lies in the affected range from ${prog.lower} up to ${prog.upper} (excluded).`, ranges: [{ exact: false, lower: prog.lower, lower_inclusive: true, upper: prog.upper, upper_inclusive: false, position: 0.78, text: "range" }] },
        created_at: new Date(Date.now() - idx * 60000).toISOString(),
        risk: { kev: listed ? { status: "listed", text: "in the CISA KEV catalog [synthetic demo data]", ransomware: "Unknown" } : { status: "not_listed", text: "not in the CISA KEV catalog" }, epss: { status: "scored", percentile: Math.max(0.05, 0.95 - idx * 0.02), score: 0.1, text: "EPSS demo value" } },
        risk_explainers: { kev: "CISA's Known Exploited Vulnerabilities catalog lists flaws that have been exploited in real attacks.", epss: "EPSS is a statistical estimate of the probability that a flaw will be exploited in the next 30 days; it is an estimate, not a verdict." },
        nvd_data_as_of: "2026-10-14T08:12:00+00:00", target_url: "https://mystore.example/",
        description: `${TEXTS[(idx + pi) % TEXTS.length]} More detail follows in the full record.\n\nWhy this was flagged: the observed version lies in an affected range.`,
        evidence: [{ kind: "observed", source: "header", detail: `${prog.tech} ${prog.version}`, weight: 0.9 }],
      });
    }
  });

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
    if (u.endsWith("/findings")) return json({ findings: params.has("empty") || params.has("scanning") ? [] : cards });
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
      window.__replay = () => this.play();
      const url = "https://mystore.example/";
      const techs = [{ name: "Apache HTTP Server", version: "2.4.49", category: "web-server" }, { name: "jQuery", version: "3.4.1", category: "js-library" }, { name: "Bootstrap", version: "3.3.7", category: "css-framework" }, { name: "nginx", version: null, category: "web-server" }];
      const steps = [
        ["agent_status", { state: "started", url, max_rounds: 5, provider: "mock" }],
        ["agent_thought", { round: 1, text: "Fingerprint the page first, using only the telemetry the browser already captured." }],
        ["tool_call", { call_id: "c1", round: 1, tool: "fingerprint_technologies", arguments: { url } }],
        ["tool_result", { call_id: "c1", tool: "fingerprint_technologies", status: "ok", result: { technologies: techs, mode: "local" } }],
        ["round_summary", { round: 1, max_rounds: 5, confidence: 0.4, open_hypotheses: 1, tool_calls_used: 1, stop_threshold: 0.8 }],
        ["tool_call", { call_id: "c2", round: 2, tool: "nvd_cve_search", arguments: { vendor: "apache", product: "http_server", version: "2.4.49" } }],
        ["tool_result", { call_id: "c2", tool: "nvd_cve_search", status: "ok", result: { lookup_status: "ok", total_matches: 40, source: "nvd_local" } }],
        ["round_summary", { round: 2, max_rounds: 5, confidence: 0.8, open_hypotheses: 0, tool_calls_used: 2, stop_threshold: 0.8 }],
        ...cards.map((c) => ["review_card", c]),
        ["agent_status", { state: "finished", status: "completed", stop_reason: "converged", rounds: 2, max_rounds: 5, tool_calls: 2, findings: cards.length, rejected_candidates: 1, injection_flags: params.has("noflags") ? undefined : 2, unresolved: [] }],
      ];
      const hold = params.has("scanning") ? steps.length - cards.length - 4 : steps.length;
      steps.slice(0, hold).forEach(([type, payload], i) => setTimeout(() => this.reply(type, payload), i * 120));
    }
  }
  window.WebSocket = Object.assign(FakeSocket, { OPEN: 1, CONNECTING: 0, CLOSING: 2, CLOSED: 3 });
})();

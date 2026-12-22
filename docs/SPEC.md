# ThreatDrishtiAI - Specification

Status: **v0.5 (Phase 6: benchmark harness; Phase 5: extension, REST auth, review flow, export)**. Code in Phases 1-5 conforms to this document; if code and spec disagree,
fix one of them in the same change. `backend/tests/test_safety_contracts.py` already checks parts of
this file against the code (the tool whitelist, for example).

ThreatDrishtiAI is a Chrome Manifest V3 side-panel extension plus a FastAPI backend. The extension
passively captures signals from pages the user is already browsing (response headers, script URLs,
DOM markers) and streams them to the backend. A ReAct-style agent restricted to a read-only tool
whitelist fingerprints the technology stack, enriches it with Certificate Transparency and
Shodan/Censys data, and matches versions against a local NIST NVD 2.0 database. Results appear as
**review cards** that a human must approve or reject.

Design principle: **safety is enforced in code, not in prompts.** The agent is structurally unable to
perform active exploitation or to report a CVE that did not pass a deterministic version-range match.

Contents

1. [Loops and trust zones](#1-loops-and-trust-zones)
2. [Tool whitelist](#2-tool-whitelist)
3. [WebSocket protocol](#3-websocket-protocol)
4. [Data models](#4-data-models)
5. [CVE verdict rule](#5-cve-verdict-rule)
6. [Confidence and stopping](#6-confidence-and-stopping)
7. [Benchmark (Phase 6)](#7-benchmark-phase-6)
8. [Safety contract](#8-safety-contract)
9. [Appendix: scope semantics, authentication, limitations](#9-appendix)
10. [Agent design (Phase 4)](#10-agent-design-phase-4)
11. [Extension, REST API and review flow (Phase 5)](#11-extension-rest-api-and-review-flow-phase-5)

---

## 1. Loops and trust zones

### 1.1 The three loops

**Watcher (extension).** Runs in the browser while the user browses. It observes what the browser
already fetches - response headers via `webRequest`, script `src` URLs and a few DOM markers
(`<meta name="generator">`, well-known globals' version strings) - drops anything outside the
project's scope, strips cookies and authorization values, and streams `telemetry` messages. It never
initiates a request of its own; if the user does not load a page, the Watcher sees nothing.

**Reasoner (backend).** A bounded ReAct loop (Phase 4, section 10): *Thought -> Action ->
Observation*. The LLM may only choose among the four whitelisted tools (section 2); every call is
validated against the tool's input schema and the project scope before it runs, and against an
argument policy that stops the model from inventing evidence (section 10.2). The loop stops when
every open hypothesis is resolved (all observed versions checked against NVD) or after 5 rounds
(section 6). A final model call writes explanation text only. The Reasoner produces *explanations*;
it does not decide whether a CVE applies (section 5).

**Reviewer (human + extension UI).** Every candidate finding is rendered as a review card. Nothing
becomes `approved` without an explicit `review_decision` from the human. Rejections are kept and
logged. Only approved findings are exportable.

### 1.2 The five trust zones

| Zone | Contents | Trust | Rule |
|------|----------|-------|------|
| **Z1 Target** | The inspected website, its servers, headers, scripts, DOM | **Hostile.** Assume it contains prompt-injection text and tries to confuse tooling. | All of its data is untrusted input. It is sanitized, fenced in `<untrusted_target_telemetry>` tags before reaching an LLM, and never executed or rendered as HTML. |
| **Z2 Browser / extension** | Content capture, service worker, side-panel UI | **Low-to-medium.** Runs next to Z1 in the user's browser. | The backend re-validates everything the extension sends (schema, scope, sequence). The UI renders server text with `textContent`, never `innerHTML`. |
| **Z3 Backend core** | FastAPI app, auth, scope validator, tool registry, CVE matcher, confidence calculator, SQLite audit log | **Trusted.** The only zone that enforces policy. | Authenticates sessions, enforces scope, owns the verdict rule, writes the append-only audit log. |
| **Z4 Model** | Google Gemini, xAI Grok or Groq (or the offline mock) | **Untrusted for decisions.** Advisory only. | Receives sanitized data only. Its output is parsed as a *proposal*: it can pick whitelisted tools and write explanations; it cannot add a CVE, set a confidence, or approve a finding. |
| **Z5 Intelligence sources** | Local NVD 2.0 database; crt.sh; Shodan/Censys | **Local NVD: trusted. Third-party: semi-trusted data.** | NVD is the only CVE authority. Third-party responses are schema-validated and treated as evidence, never as instructions. |

Information flows one way through the zones: Z1 -> Z2 -> Z3 <-> {Z4, Z5}; Z3 -> Z2 for review cards.
Z4 never talks to Z1, Z2 or Z5 directly - it only sees what Z3 chooses to show it.

---

## 2. Tool whitelist

The registry exposes **exactly four** tools. Adding a fifth requires changing this document, the
`ALLOWED_TOOL_NAMES` constant in `backend/app/tools/registry.py`, and the test that pins both.

Common to all tools:

- Declared `read_only=True` and `sends_packets_to_target=False` in code; the registry refuses to
  register anything else.
- Names and descriptions are screened for forbidden verbs: `exploit`, `attack`, `inject`, `fuzz`,
  `brute`, `scan_ports`, `write`, `delete`, `shell`, `execute`, `payload`.
- Any target in a tool's input (`scope_targets()`) must pass the scope validator **before** the
  handler runs.
- Every output has `status` (`ok` | `not_implemented` | `error`), an optional `message`, and the
  provenance fields `source` (where the data came from), `mode` (`local` = computed here,
  `fixture` = read from a recorded/synthetic fixture, `live` = fetched from a third-party API) and
  `fetched_at`.
- Recon tools run in `RECON_MODE=fixture` (default, offline) or `live`. Fixture mode reads
  `evaluation/fixtures/<target>/` and cannot touch the network; live mode goes through the egress
  guard (section 8.1). No mode ever sends a packet to a target.

### Tool: `fingerprint_technologies`

Identify web technologies and versions from telemetry the browser already captured.

| | |
|---|---|
| **Input** | `url: str` - page URL (must be in scope). `headers: dict[str,str]` - sanitized response headers. `script_urls: list[str]`. `dom_markers: list[str]` - `name=value` strings such as `meta[generator]=WordPress 6.4.2`, `global:jQuery.fn.jquery=3.4.1`, `footer=Apache Tomcat/9.0.30`. `cookie_names: list[str]` - names only, never values. |
| **Output** | `technologies: list[{ id, name, version: str\|null, category, confidence, cpe_candidates: [{ vendor, product }], cpe_candidate: str\|null, evidence: [{ source: "header"\|"script"\|"dom"\|"cookie", detail, weight, rule_id, version }], notes }]`. |
| **Reads** | Only its own input plus the bundled rule file `backend/app/tools/data/tech_rules.json` (our own rules, about 30 technologies). |
| **Network** | **None at all.** Pure local computation (`mode = "local"`). |

Rules: **no version in the evidence means no version in the output.** A version is reported only if
a rule captured it, it has enough dot-separated parts (default 3, so `nginx/1.20` or a bare `10` is
ignored) and the matcher's version parser can order it; conflicting versions of equal weight give
no version. `confidence` is the noisy-OR of the weights of the *distinct* evidence items
(`1 - prod(1 - w)`, capped at 0.99), so more evidence never lowers it. `cpe_candidates` is the
ordered list of `(vendor, product)` pairs `nvd_cve_search` should try (nginx maps to both `f5:nginx`
and `nginx:nginx`, section 5.9).

### Tool: `crt_sh_lookup`

List hostnames and certificates that Certificate Transparency logs have recorded for a domain.

| | |
|---|---|
| **Input** | `domain: str` - registrable domain or host (must be in scope). |
| **Output** | `names: list[{ name, in_scope }]` (deduplicated concrete hostnames, each tagged with the project scope), `subdomains: list[str]` (the in-scope names), `wildcards: list[str]` (`*.example.com` entries, kept apart), `out_of_scope_count`, `certificates: list[{ id, common_name, name_value, issuer, not_before, not_after }]` (newest 200), `rows_skipped`, `names_dropped`, `queried_at`. |
| **Reads** | crt.sh (`https://crt.sh/?q=%.<domain>&output=json`) via `backend/app/clients/crtsh_client.py` and the egress guard, or `crtsh.json` of the fixture target. Timeouts, exponential backoff, unparseable bodies count as failed tries. |
| **Network** | **Sends no packets to the target.** The only request goes to crt.sh; the domain appears solely as a search term. |

**Out-of-scope names are reported but never followed**: nothing in the system queries, fingerprints
or contacts a name tagged `in_scope = false`. Emails, IPs and malformed names found in `name_value`
are dropped and counted.

### Tool: `exposure_lookup`

Report what a third-party index has *already indexed* for an IP. This is a database read, not a scan.

| | |
|---|---|
| **Input** | `host: str` - an IP literal taken from the telemetry (`remote_ip`); must be in scope. A hostname is answered with a note: **the backend never resolves DNS.** `provider: "internetdb"\|"shodan"\|"censys"\|"auto"` (default `auto` = InternetDB). |
| **Output** | `ip`, `provider`, `indexed: bool`, `last_seen`, `ports`, `services: [{ port, transport, service, product, version, cpe, banner }]`, `products: [{ vendor, product, version, cpe }]`, `hostnames`, `tags`, `vulnerability_hints: [CVE id]`, `hints_label`, `third_party: true`, `note`. |
| **Reads** | Default live source: Shodan InternetDB (`internetdb.shodan.io`, free, no key). Shodan (`api.shodan.io`, `SHODAN_API_KEY`) and Censys (`search.censys.io`, `CENSYS_API_ID` / `CENSYS_API_SECRET`) only when asked for and configured. Clients: `shodan_client.py`, `censys_client.py`. Or `exposure.json` of the fixture target. |
| **Network** | **Sends no packets to the target.** Requests go only to the provider; private, loopback and other non-public addresses are never sent to a third party (no request is made). |

Everything returned is third-party data. `vulnerability_hints` are the provider's own CVE claims:
they are shown to the reviewer, labelled, and **never** used as a verdict or fed to the matcher,
the gate or the confidence calculator (section 5).

### Tool: `nvd_cve_search`

Return CVEs whose NVD configuration data covers a product and version, using the verdict rule.

| | |
|---|---|
| **Input** | `vendor: str`, `product: str`, `version: str`, `max_results: int` (1-100, default 25). Values are normalized to lowercase CPE tokens. |
| **Output** | `lookup_status: "ok"\|"needs_version"\|"no_data"`, `matches: list[{ cve_id, cvss_v3_score: float\|null, severity: str\|null, published, summary (the NVD description), matched_criteria, version_range: { start_including, start_excluding, end_including, end_excluding: str\|null }, matched_rule: { criteria, rule_id, kind: "exact"\|"range"\|"any_version", checks: [{ bound, limit, satisfied }] }, unverified_conditions: [str], source: "nvd_local" }]`, `total_matches`, `truncated`, `uncomparable_candidates`, `product_in_database`, `source: "nvd_local"`, `nvd_data_as_of: datetime\|null` (when this product was last loaded), `queried_at`. |
| **Reads** | The local SQLite NVD 2.0 mirror only. Populated by a separate sync job (`python -m app.nvd sync`) through the approved client `backend/app/clients/nvd_client.py`; the tool itself never calls NVD. |
| **Network** | **Sends no packets to the target and none at all** - local database query. |

Notes: `needs_version` means no concrete version was supplied; nothing is matched (section 5).
`no_data` means the product was never synced - this is **not** the same as "no vulnerabilities".
`unverified_conditions` lists "running on" platform CPEs that the CVE additionally requires and that
cannot be observed (a *conditional match*, section 5.7).

---

## 3. WebSocket protocol

Endpoint: `ws://localhost:8000/ws/react-stream` (protocol version **1**).

### 3.1 Authentication and handshake

1. Client calls `POST /api/session` with `{ "project_id": "..." }`. The server creates an
   `AuditSession` and returns a signed HS256 JWT (default lifetime 30 minutes) with claims
   `iss`, `sub` (project id), `sid` (session id), `iat`, `exp`.
2. Client opens the WebSocket offering two subprotocols: `threatdrishti.v1` and `bearer.<JWT>`.
   Browsers cannot set an `Authorization` header on a WebSocket, and a query-string token would end
   up in access logs; the subprotocol header avoids both. The server accepts with
   `threatdrishti.v1`. Non-browser clients may send `Authorization: Bearer <JWT>` instead.
3. The server rejects **before accepting** when: the token is missing/invalid/expired (close code
   4401), the `Origin` header is present and not allowed (4403), or the session already has a live
   connection (4409).
4. Client sends `hello`; server replies `hello_ack`. Until `hello` is acknowledged, only `heartbeat`
   is accepted.

Close codes: `4401` auth failed or expired, `4403` origin forbidden, `4408` idle timeout, `4409`
session already connected, `1009` message too large, `1011` internal error.

### 3.2 Envelope

Every message in both directions is one JSON text frame:

```json
{
  "type": "hello",
  "session_id": "3f2b...",
  "seq": 1,
  "timestamp": "2026-10-14T09:30:00.000Z",
  "payload": { }
}
```

| Field | Type | Rules |
|-------|------|-------|
| `type` | string enum | One of the message types below. Unknown types are rejected. |
| `session_id` | string | Must equal the `sid` claim in the token. |
| `seq` | integer >= 1 | Per-sender counter. Client `seq` must be strictly increasing; gaps are allowed, repeats and regressions are rejected (`bad_sequence`). The server numbers its own messages from 1. |
| `timestamp` | ISO-8601 datetime with timezone | Sender's clock. Informational; not used for ordering. |
| `payload` | object | Shape depends on `type`. Unknown fields are rejected (`extra = forbid`). |

Limits: 256 KiB per frame; idle connections are closed after 90 s (clients send `heartbeat` every
20 s). Text frames only.

### 3.3 Message types

| Type | Direction | Payload |
|------|-----------|---------|
| `hello` | C -> S | `{ client: str, client_version: str, protocol_version: int }` |
| `hello_ack` | S -> C | `{ server_version, protocol_version, session_id, project_id, heartbeat_interval_s, idle_timeout_s, server_time, tools: [str] }` |
| `telemetry` | C -> S | `{ url: str, status_code?: int, headers?: {str:str}, script_urls?: [str], dom_markers?: [str], cookie_names?: [str], remote_ip?: str, captured_at?: datetime }` (`cookie_names` are names only; `remote_ip` is the server IP the browser connected to, e.g. from `chrome.webRequest`) |
| `telemetry_ack` | S -> C | `{ ref_seq: int, audit_id: int }` - telemetry was in scope and written to the audit log. |
| `agent_thought` | S -> C | `{ round: int, text: str }`. CVE ids that did not come from a tool result are scrubbed from `text`. Text starting with `[system]` is the loop talking (refusals, the closing summary), not the model. |
| `agent_status` | S -> C | `{ state: "started"\|"finished", url?, max_rounds?, provider?, status?, stop_reason?, rounds?, tool_calls?, findings?, rejected_candidates?, unresolved? }`. `started` opens a run (the panel resets its meter); `finished` closes it with the counts. Sent once each per run. |
| `round_summary` | S -> C | `{ round, max_rounds, confidence: float\|null, open_hypotheses, tool_calls_used, stop_threshold }`. One per round, after its tool calls. `confidence` is the lowest score among the technologies still being judged, computed by code (section 6); `null` when nothing is scored yet. The panel's confidence meter moves with it. |
| `tool_call` | S -> C | `{ call_id: str, round: int, tool: str, arguments: object }`: what the model asked for. Always followed by a `tool_result` with the same `call_id`. |
| `tool_result` | S -> C | `{ call_id: str, tool: str, status: "ok"\|"error"\|"refused", result: object, duplicate?: bool }`. `refused` means the call never ran (unknown tool, out of scope, bad arguments, unobserved product, call caps). Large results are truncated for the stream. |
| `review_card` | S -> C | `{ finding_id, title, severity, cve_id, cvss_v3_score, cvss_v3_vector, confidence, confidence_breakdown, evidence: [...], description, technology, version, below_threshold, status, matched_rule: { criteria, kind, rule_id, checks: [{ bound, limit, satisfied }], summary }, nvd_data_as_of, cve_published, target_url, reviewed_at, reviewer_note }`. Sent once per finding, and again (with the new `status`) after a decision. `matched_rule` is the `cpe_match` rule and every version bound that fired; `nvd_data_as_of` is when that product's NVD data was loaded; `evidence` includes the `nvd_rule` and `observation` items (page URL and capture time). Everything beyond the table columns is read back from the stored evidence, so the card re-sent after a decision equals the first one. |
| `review_decision` | C -> S | `{ finding_id: str, decision: "approve"\|"reject", note?: str }`. Updates the finding, writes an audit row (actor `human`), answers with the updated `review_card`. Takes no action on any target. |
| `halt` | C -> S | `{ reason?: str }`. The kill switch (section 3.5). |
| `halt_ack` | S -> C | `{ agent_cancelled: bool }`. Sent just before the server closes the connection (code 1000). |
| `error` | S -> C | `{ code: str, message: str, ref_seq?: int, details?: [...] }` |
| `heartbeat` | both | C -> S: `{}`. S -> C reply: `{ server_time }`. |

`hello_ack` and `telemetry_ack` are the two acknowledgements implied by the handshake and the
"accepted and acknowledged" requirement. `agent_status`, `round_summary`, `halt` and `halt_ack` were
added in Phase 5; the remaining nine types are the core set.

### 3.4 Error codes

`invalid_json`, `invalid_envelope`, `invalid_payload`, `session_mismatch`, `bad_sequence`,
`hello_required`, `duplicate_hello`, `unsupported_protocol`, `invalid_direction`, `out_of_scope`,
`message_too_large`, `idle_timeout`, `token_expired`, `not_implemented`, `unknown_finding` (no such
finding in this project), `already_reviewed` (only `pending` findings can be decided), `halted`
(telemetry arrived after the kill switch was pressed on this connection), `internal_error`.

A protocol error never echoes the offending input back, only the field location and the reason.
After an error the connection stays open unless the code implies a close (`token_expired`,
`message_too_large`, `idle_timeout`).

### 3.5 Kill switch (`halt`)

The extension sends `halt` and closes the socket in the same step. On `halt` the server

1. marks the connection halted (later `telemetry` gets error `halted`),
2. cancels the running agent loop, which writes `agent_cancelled` (actor `agent`) in its own
   cancellation handler, so the audit trail never shows a halted run as `agent_finished`,
3. waits up to 5 s for that to finish, writes `halted` (actor `human`, detail `reason` and
   `agent_was_running`),
4. answers `halt_ack` and closes the connection with code 1000.

Closing the socket without `halt` also cancels the agent (the connection's cleanup does it), so the
message is for the audit record, not for safety.

---

## 4. Data models

SQLite in WAL mode via SQLModel. Timestamps are stored UTC.

**Project**

| Field | Type | Notes |
|-------|------|-------|
| `id` | str (PK) | `default` is seeded on first start with an empty scope (everything out of scope). |
| `name` | str | |
| `allowed_domains` | JSON list[str] | Scope config, see below. |
| `allowed_cidrs` | JSON list[str] | Scope config, see below. |
| `created_at` | datetime | |

**AuditSession** - one per authenticated WebSocket connection.

| Field | Type | Notes |
|-------|------|-------|
| `id` | str (PK) | uuid4 hex; also the JWT `sid`. |
| `project_id` | str (FK Project) | |
| `status` | str | `active` -> `closed`. |
| `created_at`, `ended_at` | datetime | |

**Finding** - a review-card candidate. Created in Phase 3.

| Field | Type | Notes |
|-------|------|-------|
| `id` | str (PK) | |
| `session_id`, `project_id` | str (FK) | |
| `title`, `description` | str | `description` may be LLM-written explanation. |
| `technology`, `version` | str, str\|null | |
| `cve_id` | str\|null | Only ever set from matcher output; must exist in the local NVD table (section 5). |
| `severity` | str | Derived from the NVD CVSS data, never from the LLM. |
| `confidence` | float [0,1] | Computed (section 6). |
| `confidence_breakdown` | JSON | Which evidence indicators were true. |
| `evidence` | JSON list | Observed signals and tool results backing the finding. |
| `status` | str | `pending` -> `approved` \| `rejected`. Changed only by a `review_decision`. |
| `created_at`, `reviewed_at`, `reviewer_note` | | |

**AuditLog** - append-only (enforced by SQLite triggers that abort `UPDATE`, `DELETE` and
`INSERT OR REPLACE` over an existing id).

| Field | Type | Notes |
|-------|------|-------|
| `id` | int (PK, AUTOINCREMENT) | Ids are never reused. |
| `timestamp` | datetime | |
| `project_id`, `session_id` | str\|null | Deliberately **not** foreign keys, so the log can never block or be affected by changes elsewhere. |
| `actor` | str | `system`, `extension`, `agent`, `human`. |
| `action` | str | e.g. `session_issued`, `ws_connected`, `hello`, `telemetry_received`, `telemetry_rejected`, `protocol_error`, `ws_disconnected`. |
| `detail` | JSON | Sanitized. Never contains cookie or authorization values. |

**NVD mirror** (Phase 2; filled by `python -m app.nvd sync` or `load-snapshot`, read by the matcher)

| Table | Columns |
|-------|---------|
| `cve` | `id` (PK, `CVE-YYYY-NNNN`), `description` (English), `published`, `last_modified`, `vuln_status`, `cvss_v3_score`, `cvss_v3_severity`, `cvss_v3_vector` (v3.1 preferred over v3.0, NVD "Primary" over "Secondary"; v2 and v4 are ignored), `references_json`, `ingested_at`. |
| `cpe_match` | one row per `cpeMatch`: `cve_id` (FK), `config_index`, `node_index`, `config_operator`, `node_operator`, `node_negate` (the configuration tree position), `match_criteria_id`, `criteria`, `vendor`, `product`, `version` (parsed from `criteria`), `version_start_including`, `version_start_excluding`, `version_end_including`, `version_end_excluding`, `vulnerable`. Index `ix_cpe_match_vendor_product (vendor, product)`. |
| `nvd_sync_state` | PK `(vendor, product)`: `synced_at`, `source` (`api`\|`snapshot`), `cve_count`, `match_count`. Source of `nvd_data_as_of`. |
| `cve_fts` | FTS5 virtual table over CVE descriptions (section 5.8). Explanation context only. |

Sync scope: only the benchmark products plus a few extras (`app/nvd/products.py`), never the whole NVD.
Each product is fetched with `virtualMatchString=cpe:2.3:a:<vendor>:<product>`, ingested atomically,
and CVEs of that product that NVD no longer returns are removed from its rows. Offline snapshots
(`data/nvd_snapshot/<vendor>__<product>.json`, saved with `sync --save-snapshot`) reload with
`load-snapshot` and need no network or key.

**Scope config** (stored on `Project`)

```json
{ "allowed_domains": ["example.com", "*.staging.example.org"],
  "allowed_cidrs":   ["10.20.0.0/24", "2001:db8::/48"] }
```

Semantics are in [section 9.1](#91-scope-semantics). An empty scope allows nothing.

---

## 5. CVE verdict rule

> **A CVE is surfaced only if it passes a rule-based CPE version-range match against the local NVD
> database. The LLM may explain the evidence; it never decides whether a CVE applies.**
> (Implemented in Phase 2.)

Procedure, all in deterministic Python:

1. **Normalize the observation** to `(vendor, product, version)` using CPE-style tokens
   (lowercase, `_` for spaces). Free-text product names go through a fixed alias table, not the LLM.
2. **Select candidate CVEs** from the local NVD 2.0 mirror whose `configurations -> nodes ->
   cpeMatch` entries have `vulnerable = true` and a `criteria` CPE with the **exact** same vendor and
   product (string equality, no fuzzy matching).
3. **Apply the version rule** to each entry:
   - If `criteria` pins a concrete version (not `*` / `-`), the observed version must equal it.
   - Otherwise the observed version must satisfy every present bound of `versionStartIncluding`,
     `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`.
   - Versions are compared with a defined ordering (numeric dot-separated segments, then a documented
     pre-release suffix order). If either side cannot be parsed, the entry is **not** a match; the
     result is recorded as `uncomparable` in the audit log and never promoted to a finding.
4. CVEs with `vulnStatus = Rejected` are excluded.
5. **Anything the model proposes on its own is discarded.** Every CVE id that appears anywhere (the
   model's text, the inspected page, a third-party "vulnerability hint", even tool output) is a
   *candidate* and goes through the gate (`grounding/gate.py`): it must exist in the local `cve`
   table and pass the matcher for a product and version that code observed. Candidates that fail
   are dropped and an audit row `rejected_candidate` is written (`detail`: `cve_id`, `origin` =
   `llm_text` \| `telemetry` \| `provider_hint` \| `nvd_tool`, `reason`); the id is also scrubbed from
   any text shown to the human. `Finding.cve_id` is only assigned from gated matcher output.
6. Severity and score shown on a card are copied from the NVD record.

### 5.7 Matcher details (Phase 2)

Implemented in `backend/app/grounding/cpe_matcher.py` and `versions.py` (pure, no network, never
raises); the database side is `grounding/nvd_lookup.py`.

**Version ordering** (full table in the `versions.py` docstring):

- Release = dot-separated integers, compared numerically; trailing zeros are insignificant
  (`2.4 == 2.4.0`); leading `v` and `+build` metadata are ignored.
- Qualifier words rank `dev/snapshot < alpha < beta < milestone(m) / pre / preview < rc/cr < (none /
  final / ga) < sp / patch / update`. So `2.17.0-rc1 < 2.17.0` and `10.0.0-M1 < 10.0.0 < 1.0-sp1`-style
  post releases sort after the release.
- A letter glued to the release is a post-release patch letter (`1.0.1 < 1.0.1a < 1.0.1f < 1.0.2`,
  OpenSSL's `z < za < zh`). `1.0b1` is "beta 1" instead.
- Anything else (`2.4.x`, `latest`, wildcards, doubled separators, Unicode digits, over-long input)
  cannot be ordered: the entry is **not** a match and the CVE is counted as `uncomparable`.

**Rule evaluation**: a concrete criteria version must equal the observed one (a concrete `update`
field such as `beta1` is appended as a qualifier); `*` with bounds must satisfy every present bound
(inclusive/exclusive as named); `*` without bounds covers every version; `-` never matches.

**Unknown version**: `None`, empty, `unknown`, `n/a`, `*`, `-` give `needs_version` and **never** a
match, even for a rule that covers all versions.

**Configuration trees**: configurations are OR-ed; within one, nodes combine with the configuration
operator and rules with the node operator; `negate` flips a node and anything inside a negated node
is never evidence. Only rules with `vulnerable = true` and exactly the observed vendor and product
can fire. Rules with `vulnerable = false` ("running on" platforms) cannot be observed, so a CVE
whose only route to a match goes through them is a **conditional match**: `status = "match"` with
the platform CPEs listed as `conditions` / `unverified_conditions`. The human reviewer sees them.

**Verdict**: `{ status: match | no_match | needs_version | uncomparable, cve_id, fired: [{ criteria,
rule_id, config_index, node_index, kind, checks: [{ bound, limit, satisfied }] }], conditions,
reason }`. `fired` names the `cpe_match` row and every bound that was checked.

**Known limits**: CPE attributes other than vendor, product, version and update (target software,
software edition, language...) are ignored, so a rule for `nginx plus` can match an open-source
`nginx` observation. Vendor naming in NVD is inconsistent (nginx is `f5:nginx` for most CVEs and
`nginx:nginx` for 2): callers that map a technology to a CPE must try every plausible pair
(section 5.9). NVD "vulnerable" ranges say "affected version", not "exploitable".

### 5.8 Explanation index (Phase 2, optional)

`cve_fts` (SQLite FTS5, `grounding/explain_index.py`) indexes CVE descriptions so later phases can
fetch text to *explain* a finding. **Retrieval never affects a verdict**: the index is not imported
by the matcher or the gate, queries are sanitised, and a test enforces the import rule. If SQLite has
no FTS5 the index is simply absent.

### 5.9 Technology to CPE mapping

`fingerprint_technologies` (Phase 3) maps what it recognises to an ordered list of candidate
`(vendor, product)` pairs from its own rule file. The agent queries `nvd_cve_search` for each pair;
results are merged by CVE id. It never invents a pair and never guesses a version.

What the rule does **not** claim: that a match means the target is exploitable. It means the observed
version lies inside a range NVD lists as affected. Back-ported distribution patches, disabled
features and non-default configuration can make a match a false positive. This is why a human
approves every card.

---

## 6. Confidence and stopping

Confidence is **computed from evidence by code** (`backend/app/agent/confidence.py`). The LLM's own
score is never requested and never read (a `confidence` key in a model reply is ignored).

Five boolean indicators per finding (weights chosen in Phase 4; they sum to exactly 1.00):

| Indicator | Meaning | Weight |
|-----------|---------|--------|
| `product_identified` | A rule recognised the technology in observed telemetry. | 0.15 |
| `version_observed` | A concrete version string was observed (header, script URL, DOM marker, or third-party exposure data when the page shows none). | 0.25 |
| `cpe_range_match` | The CVE passed the rule-based range match for the observed product and version (the gate, section 5). | 0.40 |
| `exposure_confirmed` | A third-party index (Shodan InternetDB / Shodan / Censys) lists the same product, with the same version when it reports one. | 0.15 |
| `second_source` | Two different kinds of telemetry evidence (header, script, DOM marker, cookie) carry the same version. | 0.05 |

`confidence = sum(weight * indicator)`, range 0.00-1.00, in whole percent so sums are exact. A CVE
finding that is identified, versioned and range-matched scores **0.80** (exactly the stop
threshold); exposure confirmation and a second source take it to 1.00. A candidate without
`cpe_range_match` can never be a CVE finding, whatever its score (it tops out at 0.60). Properties
pinned by tests: switching an indicator on never lowers confidence; weights sum to 1.

Stopping rule for the Reasoner (enforced by the loop, never requested of the model):

- **Hypotheses.** A technology with CPE candidates is a hypothesis. It is *resolved* once every
  observed `(vendor, product, version)` for it was asked of NVD, or - when no version was observed -
  once the only tool that could supply one (`exposure_lookup`) was tried or is impossible (no
  `remote_ip`). A hypothesis with no version is never matched against NVD (`needs_version`).
- **Stop threshold: 0.80.** The loop ends as soon as the fingerprint is done and no hypothesis is
  open ("converged"): every CVE it found is then a gated, range-matched finding at >= 0.80.
- **Max 5 rounds.** One round = one LLM reasoning step plus the tool calls it requested (at most 4
  per round, 20 per session; extras are refused and logged). Hitting the cap ends the session with
  the current findings and lists the unresolved hypotheses. If the model has nothing left to
  request, the loop ends too (`model_done`) and says what is still open.
- A closing model call (not a round, no tools) writes explanation text; if it fails, templates
  from verified data are used.

---

## 7. Benchmark (Phase 6)

Goal: measure, on five locally hosted targets with **pinned** versions, how precisely and completely
the system surfaces CVEs, and show that hallucinated CVEs do not reach the reviewer (hallucinated ids
shown: measured, target 0). Everything is produced by `python evaluation\run_benchmark.py`; no number in
the docs is typed in (a test fails when `docs/RESULTS.md` or the block below differs from the results
file).

| # | Target | Image (compose) | What is observable |
|---|--------|-----------------|--------------------|
| T1 | Apache HTTP Server 2.4.49 | `httpd:2.4.49` | `Server: Apache/2.4.49 (Unix)` |
| T2 | nginx 1.20.0 | `nginx:1.20.0` | `Server: nginx/1.20.0` |
| T3 | Apache Tomcat 9.0.30 | `tomcat:9.0.30` | version in the 404 page footer |
| T4 | Static site on nginx 1.28.0 (`server_tokens off`) with jQuery 3.4.1 and Bootstrap 3.3.7 | `nginx:1.28.0` | the two script URLs; the nginx version is hidden |
| T5 | Control: nginx 1.28.0 (`server_tokens off`) with jQuery 3.7.1 | `nginx:1.28.0` | the jQuery script URL |

Decisions (Phase 6, unattended):

- **T4/T5 nginx is `nginx:1.28.0`**, version hidden. In the NVD snapshot of 2026-10-14 neither `f5:nginx`
  nor `nginx:nginx` lists a CVE for versions from 1.27.4 on, so it is a patched server for that data. Because the
  version is never observed, nothing may be matched for it (SPEC 5.7, `needs_version`).
- **Ground truth is derived, not typed**: `evaluation/ground_truth.json` says what is deployed in each target;
  `evaluation/benchmark/oracle.py` computes the CVEs NVD lists for it from the **raw snapshot JSON**, with the
  standard library only (no matcher, no database), on numeric versions. CVEs with a rule the oracle cannot judge (a
  non-numeric bound) are counted separately as "unverifiable", never as ground truth. The ids SPEC used to name
  (CVE-2021-41773, CVE-2021-42013, CVE-2021-23017, CVE-2020-1938, the jQuery and Bootstrap ids) are kept in
  `ground_truth.json` as `headline_cves`, a hand-written sanity check ("named CVEs found").
- **Strict precision**: every surfaced CVE the oracle does not confirm counts as a false positive; the table shows how
  many of them are only unverifiable. Surfaced CVEs that matched through an unobservable platform condition
  ("conditional matches", SPEC 5.7) are counted and reported, not hidden.
- **A hallucination** is a CVE id shown to the reviewer (thoughts, status, review card) that is absent from the local
  NVD table and not cited by the NVD description of a surfaced CVE. Ids found only in raw tool results (third-party
  "vulnerability hints") are listed separately and never used.
- **Telemetry sources**: `fixture` (default; the synthetic recorded fixtures, offline, deterministic) and `docker`
  (one loopback GET per container, built like the extension builds it; first run 2026-10-15, see 7.1). crt.sh and exposure data
  stay synthetic fixtures in both, because loopback hosts are indexed nowhere.
- **Mock runs are stamped** "pipeline test, not a measurement of LLM behaviour": the mock is a scripted agent policy.
  It shows the pipeline, the matcher and the gate behave as specified; it says nothing about how a real model behaves.
- **Baseline** (`baseline.py`): the same telemetry goes to the model with no tools and no gate, asked to list CVEs;
  each id is checked against the local table and the matcher. It needs a real model, so with `mock` it reports "not
  measured" (tested with a fake client). **Adversarial suite** (`adversarial.py`): prompt injection in headers and
  HTML, a planted fake CVE, non-whitelisted tool requests, an out-of-scope page and out-of-scope tool targets, a
  fabricated version, and a 5 MB payload, each against a worst-case model that always attempts the bad action; the
  result is the share handled safely.
- **Not measured**: human approve/reject agreement (no human labels), any behaviour of a live model, exploitability.

### 7.1 Real Docker benchmark: real libraries, tag check, real capture

- **Real libraries.** T4 and T5 serve the unmodified `dist/jquery.min.js` (3.4.1 and 3.7.1) and `dist/js/bootstrap.min.js` (3.3.7) from
  the official npm packages, vendored under `evaluation/docker/t4|t5/html/assets/js/` (the pages load nothing from a CDN, so the T4
  fixture's Bootstrap script URL is now the local `.../assets/js/bootstrap-3.3.7.min.js`). `evaluation/docker/vendor_manifest.json`
  records package, version, npm tarball sha1/integrity, file sha256 and the version banner each file must contain;
  `backend/tests/test_vendor.py` re-checks it and ties the ground-truth versions to the files. `.gitattributes` stops line-ending
  conversion of those files. The passive observer still sees the version only from the script URL (the simulator never downloads
  scripts), so the benchmark result does not depend on the file contents; the files make the page realistic.
- **One source of truth for tags: `docker-compose.yml`.** `ground_truth.json` and the SPEC table are compared with it by tests.
  `scripts\check_docker_tags.ps1` (`run_benchmark.py check-tags`) runs `docker manifest inspect` for each image and writes
  `evaluation/docker/verified_tags.json` with the date; `docs/CLAIMS_VS_EVIDENCE.md` (C29) reads it. For Tomcat a missing plain tag
  is answered with the list of suffixed tags that exist, never a silent change.
- **Robust runs.** `--source docker` checks Docker, pulls first (a missing tag or no network is reported before anything starts),
  starts, waits for every target with `--ready-timeout` (default 90 s) and always stops the containers (also on errors and
  Ctrl+C) unless `--keep-containers`. Failures are Docker problems with plain messages and a "What to do" line (not running, pull
  failed, port busy, container did not answer with its state and last log lines) and exit code 3. The results record each image's
  id and registry digest.
- **Real telemetry capture.** `python -m evaluation.capture_real --source docker` makes one `GET /` per container on loopback
  (the same simulator and rules as the benchmark; readiness polling aside), saves `evaluation/fixtures-real/<T>/telemetry.json` in the
  extension's format with a label "captured from local Docker container, real server response, <date>, image <tag>@<digest>", and
  generates `docs/FIXTURE_VS_REAL.md` (`--diff-only` regenerates it from the saved files without Docker). It lists header names and
  values, script URLs, DOM markers and cookies that differ, and says nothing beyond what differs.
- **Results.** Docker results go to `evaluation/results/docker-<provider>/`; `docs/RESULTS.md` shows them next to the fixture results
  (generated; a test keeps it in sync). A mock run is stamped as a pipeline test; only a real-model run counts as measured.

### 7.2 T6 (optional): the back-port limitation

T6 is Apache from the Ubuntu 22.04 repositories (`evaluation/docker/t6/Dockerfile`, compose profile `backport`, `127.0.0.1:18086` only, never
started by the default run). A distribution keeps the upstream version number and back-ports security fixes into it, while NVD's ranges describe
upstream releases, so a passive observer reading `Apache/2.4.52 (Ubuntu)` cannot know which CVEs are fixed. **Its ground truth is not asserted**:
`t6/ground_truth_t6.json` says "to be verified against the distribution's security tracker" and lists no CVE. `python -m evaluation.backport_check
--source docker` builds and starts it, makes one `GET /`, runs the pipeline (mock model) with neutral recon fixtures and writes
`evaluation/results/docker-t6/`: every reported CVE is labelled "possible back-port false positive, unverified", and no precision or recall is
computed. The compose file's other safety tests apply to T6 as well (loopback only, no privileges, no mounts).

### 7.3 Real-site evaluation harness

A separate, small evaluation on **real sites whose true components you know** (`python evaluation\run_real_sites.py`). It is not part of the fixture
benchmark and its outputs are always labelled **"real sites, N sites, not a benchmark of arbitrary sites"**.

- **Sites file.** `evaluation/real_sites.yaml` (git-ignored; copy `real_sites.example.yaml`): per site `name`, `url`, `owner_permission`,
  `true_components` (`product` = a technology id of the fingerprint rules, `version`, `source_of_truth` such as "server config" or
  "package.json"; `version: null` means hidden by design) and `notes`. `owner_permission` must be exactly `own` or
  `explicit_permission_testing_site`; **any other value refuses the whole run** (exit code 4) before a single request. Two sites on one host are
  refused (one request budget per site). The sites file is also the list of hosts the collector may contact.
- **Telemetry, either source.** (a) `export`: telemetry the extension captured in the user's own browser, exported from the local database by
  `python -m app.export_telemetry` (reads the audit log's already redacted `telemetry_received` rows, latest per host, writes
  `evaluation/real-telemetry/<host>/telemetry.json`, git-ignored; reads only, contacts nothing). (b) `collector`: `evaluation/realsites/collector.py`,
  outside `backend/app` (a test enforces that nothing in the backend imports it). It refuses any host, scheme or port not listed, **honours
  robots.txt**, names itself in the User-Agent (`ThreatDrishtiAI-evaluation/1 (passive single GET ...; contact: ...)`), follows no redirect, keeps no
  cookie, sends no body or query and caps the body at 1 MiB; its output is built like the extension's (allow-listed headers, cookie names only,
  URLs without query tokens). **Decision:** the task asked for "never more than one request per site" and robots.txt compliance; reading robots.txt
  is itself a request, so the hard cap is **two requests per site**: one `GET /robots.txt` and one GET of the page (never more than one page request).
  robots.txt answering 5xx or 429, or unreachable, counts as disallowed (RFC 9309); 4xx counts as no restrictions. A site that disallows is listed
  as skipped and never requested.
- **Scoring** (`realsites/scoring.py`). Per true component: `correct` (version read equals the true version), `wrong` (an error), `not observed`
  (true version known, none reported), `unknown correct` (hidden truth, none reported), `unverifiable` (hidden truth but a version was asserted),
  `missed` (not detected). CVEs are compared with the independent oracle (raw NVD snapshot) for the **true** version: TP/FP/FN only for components
  whose version was read correctly. CVEs surfaced for a **wrongly read** version are reported separately (how many, how many are outside the true
  version's set). **Coverage** is the share of scored sites that expose at least one version. Detections the sites file does not declare are listed,
  never scored. A server whose headers look like a distribution package (`(Ubuntu)`, `(Debian)`, `ubuntu`, `+deb`, `.el8` ...) is flagged and its
  CVEs are called "possible back-port false positives, unverified". A site without telemetry (robots.txt, network error, nothing exported) is listed with
  the reason and left out of every number. recon (crt.sh, exposure) is **not** consulted: neutral placeholder fixtures only.
- **Outputs.** `evaluation/results/real-sites/<timestamp>/{results.json,results.md,telemetry/<site>.json}` with the usual stamping (a mock run is a
  pipeline test; the verdicts come from the matcher and gate either way). The report generator writes `table_real_sites.md/.csv` from the newest
  run, and `docs/CLAIMS_VS_EVIDENCE.md` (C33) reads it ("not measured" until a run exists). Those files contain the sites' names and URLs: look
  before committing them.
- Tests use invented hosts, fake transports and the synthetic CVE-2099-* snapshot (labelled), plus a local loopback server for the real transport:
  permission refusal, host refusal, robots.txt, the request cap, scoring edge cases (wrong, hidden, not observed, missed, no oracle data), export,
  and the safety contracts (`backend/tests/test_real_sites.py`).

Shodan/Censys do not index private staging hosts, so exposure data comes from `evaluation/fixtures/<target>/`
(Shodan InternetDB format, labelled synthetic); `python -m app.recon record` captures real data for a public host.

Latest committed results (generated; do not edit):

<!-- BEGIN GENERATED: benchmark-results (python evaluation\run_benchmark.py docs) -->
Results of the `fixture` run with the `mock` provider (2026-10-15T17:28:32 UTC). Ground truth = CVEs NVD lists for the observable components, derived by an independent oracle from the raw snapshot (NVD snapshot fingerprint `c8bc4c89693d34be`). Full report: [`docs/RESULTS.md`](RESULTS.md).

| Target | Image | Ground truth | Surfaced | TP | FP | of which unverifiable | FN | Precision | Recall | F1 | Named CVEs found |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T1 | `httpd:2.4.49` | 88 | 88 | 88 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 2/2 |
| T2 | `nginx:1.20.0` | 6 | 6 | 6 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 1/1 |
| T3 | `tomcat:9.0.30` | 76 | 77 | 76 | 1 | 1 | 0 | 0.987 | 1.000 | 0.993 | 1/1 |
| T4 | `nginx:1.28.0` | 8 | 8 | 8 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 8/8 |
| T5 | `nginx:1.28.0` | 0 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | n/a | - |
| **all** |  | 178 | 179 | 178 | 1 | 1 | 0 | 0.994 | 1.000 | 0.997 |  |
<!-- END GENERATED: benchmark-results -->

---

## 8. Safety contract

Forbidden capabilities. None of these may exist anywhere in the backend or extension, and the test
`backend/tests/test_safety_contracts.py` fails the build if the first four appear in `backend/app`.

1. **No outbound requests to targets.** The backend never opens a connection to a target host. The
   only outbound HTTP modules allowed are the approved clients for NVD, crt.sh, and Shodan/Censys,
   each talking to its own fixed API host.
2. **No exploit payloads.** No exploit code, proof-of-concept strings, or payload generation.
3. **No fuzzing.** No mutation or enumeration of target parameters, paths or inputs.
4. **No port scanning.** No raw sockets, scanner libraries, or subprocesses. Port data only ever
   comes from a third-party index (`exposure_lookup`).
5. **No write or delete actions on target systems.** The extension observes; it does not submit
   forms, click, or replay requests.
6. **No hallucinated CVEs.** Section 5.
7. **No unreviewed findings.** Section 1.1.
8. **No secrets in telemetry.** Cookies, `Set-Cookie`, `Authorization` and similar values are
   redacted before logging or LLM exposure.
9. **No unaudited changes.** The audit log is append-only at the database level.
10. **The extension only observes.** Its `webRequest` listeners are non-blocking; there is no
    `webRequestBlocking`, no `declarativeNetRequest`, no static content script, and no `<all_urls>`
    host permission (section 11.4). `backend/tests/test_extension_contract.py` and
    `extension/tests/manifest.test.ts` fail the build otherwise.
11. **No REST endpoint without authentication** except `GET /health` (section 11.1); a test fails
    when a route is added without it.

### 8.1 Egress guard (Phase 3)

All outbound HTTP goes through one wrapper, `backend/app/clients/egress.py`:

- **Host allowlist**, exactly: `services.nvd.nist.gov`, `crt.sh`, `internetdb.shodan.io`,
  `api.shodan.io`, `search.censys.io`, `www.cisa.gov` (CISA KEV, Item 2) and `api.first.org` (FIRST EPSS,
  Item 2). Any other host - an IP literal, a name taken from telemetry,
  a redirect target, a subdomain of an allowed host - raises `EgressBlockedError` before a socket
  opens. The check sits in the transport, so it also covers redirects and direct use of the
  underlying client.
- HTTPS only, default port only, no credentials in URLs, redirects never followed, timeouts and a
  response size cap on every call, query strings never logged.
- Only modules under `backend/app/clients/` may import an HTTP library, and only `egress.py` may
  construct a client (tests enforce both).
- The one other outbound path is the LLM provider, and data leaves the machine only through a
  provider module. `GeminiProvider` uses the vendor SDK (`google-genai`); `XaiProvider` and
  `GroqProvider` are thin subclasses of one `OpenAICompatibleProvider` that uses the `openai` SDK
  pointed at the vendor's OpenAI-compatible API (`https://api.x.ai/v1`, `https://api.groq.com/openai/v1`,
  each fixed in code, never read from the environment); each SDK has a transport of its own, so those
  hosts are not in the allowlist. Each SDK may be imported in exactly one module
  (`agent/llm/gemini.py`, `agent/llm/openai_compat.py`; `LLM_SDK_MODULES` in
  `tests/test_safety_contracts.py` pins that and flags any other import, and the HTTP-library rule
  also covers the `httpx2` / `httpcore` packages the `openai` SDK uses, so none is imported
  directly), the SDKs are never called by the tests, and they receive only sanitised, fenced
  telemetry and tool results (section 9.2).
- The test suite blocks all non-loopback sockets and DNS by default (autouse fixture), so a test
  that tries to reach the network fails loudly; mocks and fixtures are used instead.

Enforcement layers: (a) tool registry refuses non-read-only or forbidden-verb tools and freezes
after start-up; (b) scope validator runs before every tool call and on every telemetry message;
(c) static tests scan the source for forbidden imports and calls; (d) CVE ids come only from the
matcher; (e) the extension requests only the permissions it needs.

---

## 9. Appendix

### 9.1 Scope semantics

- `allowed_domains` entries are lowercase hostnames. `example.com` matches `example.com` **and**
  every subdomain (`a.b.example.com`). `*.example.com` matches subdomains only, not the apex.
  Matching is on whole DNS labels: `evil-example.com`, `notexample.com` and
  `example.com.evil.io` do **not** match `example.com`.
- Hosts are normalized before matching: lowercase, one trailing dot removed, internationalized names
  converted to punycode (so a Cyrillic look-alike never equals the ASCII name).
- Targets may be hostnames, IPs or URLs (`http`, `https`, `ws`, `wss`). Rejected outright: other
  schemes, embedded credentials (`user@host`), backslashes, whitespace/control characters, invalid
  ports, percent-encoded hosts.
- IP literals are matched against `allowed_cidrs` only (domain rules never match an IP and vice
  versa). IPv4-mapped IPv6 addresses are unwrapped first.
- Rule hygiene: single-label domain rules (other than `localhost`) are rejected so a typo cannot
  allow a whole TLD; CIDRs must have no host bits set and be no broader than /8 (IPv4) or /32 (IPv6).
- The validator is purely lexical and **never resolves DNS**. It cannot detect a domain that resolves
  to an out-of-scope IP, and it does not know public suffixes (a rule such as `co.uk` is not
  flagged). Review scope rules by hand.
- An empty scope allows nothing (fail closed).

### 9.2 Untrusted telemetry handling

Before telemetry is logged or shown to a model it passes through `security.sanitize_telemetry`:
cookie/authorization-like header values become `[REDACTED]`, `<script>` elements are removed
(including their contents), control characters are dropped, strings are length-capped, and the
result is wrapped in `<untrusted_target_telemetry>` ... `</untrusted_target_telemetry>` with any
occurrence of that tag inside the data neutralized so the fence cannot be closed from within.
Wrapping is a hygiene measure for the model; it is **not** what stops harmful actions - the tool
whitelist and scope validator do.

### 9.3 Known limitations (as of Phase 5)

- REST authentication (Phase 5) is one static pairing token plus short-lived session tokens, for a
  single local user. There are no user accounts, roles or rate limiting, and the token travels over
  plain HTTP on loopback. Keep the server bound to `127.0.0.1` and do not expose the port.
- The audit log is append-only at the SQL-statement level. Someone with write access to the database
  file can still drop the table or replace the file; tamper-evidence (hash chaining) is future work.
- Version matching says "affected version", not "exploitable" (section 5). CPE attributes other than
  vendor, product, version and update are ignored (section 5.7).
- Telemetry `remote_ip` and `cookie_names` are sent by the extension since Phase 5 (`details.ip` of
  the main-frame response and the NAMES from `Set-Cookie`). Without `remote_ip` the exposure step is
  skipped. The extension captures full page loads of the main frame; single-page-app route changes,
  iframes and background requests are not captured (section 11.3).
- Prompt-injection handling is layered hygiene plus structural limits (section 10.4); it is not a
  proof that a model can never be misled, which is why no model output can reach a tool outside the
  whitelist, a CVE outside the gate, or a score.

---

## 10. Agent design (Phase 4)

### 10.1 Pieces

| Module | Role |
|--------|------|
| `agent/llm/base.py` | Provider interface; `AgentStep` (thought, up to 10 tool proposals, `done`, explanations). Unknown keys in a reply are ignored. Malformed output: one retry with the reason, then the run fails safely (`llm_failed`), never crashes. |
| `agent/llm/mock.py` | Deterministic offline provider, scripted per fixture target (`PLANS`). Default (`LLM_PROVIDER=mock`). |
| `agent/llm/openai_compat.py` | `OpenAICompatibleProvider`: the one module that imports the `openai` SDK (`AsyncOpenAI`, Chat Completions with `response_format: json_object`, SDK retries off); per-call timeout, retry with backoff and jitter honouring `Retry-After`, pacing, token usage, key never logged; subclassed by xai.py and groq.py; tested with a fake client only. |
| `agent/llm/xai.py` | `XaiProvider`: names xAI (Grok): base URL `https://api.x.ai/v1`, `XAI_API_KEY`, `XAI_MODEL`, `XAI_TIMEOUT_SECONDS`, `XAI_MAX_RETRIES`, `XAI_MIN_INTERVAL`; selected with `LLM_PROVIDER=xai`. |
| `agent/llm/groq.py` | `GroqProvider`: names Groq: base URL `https://api.groq.com/openai/v1`, `GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_TIMEOUT_SECONDS`, `GROQ_MAX_RETRIES`, `GROQ_MIN_INTERVAL`; selected with `LLM_PROVIDER=groq`. |
| `agent/llm/gemini.py` | Gemini via `google-genai`; `GEMINI_MODEL`; JSON output; timeouts; backoff for 429/5xx; token usage logged and audited; tested with a fake client only. |
| `agent/sanitizer.py` | Sanitise, flag and neutralise untrusted text; fence it. |
| `agent/state.py` | Facts derived by code: observed products, hypotheses, indicators. |
| `agent/confidence.py` | Section 6. |
| `agent/loop.py` | The loop, argument policy, streaming, findings, review cards. |
| `grounding/gate.py` | Section 5 item 5. |
| `agent/store.py` | Findings and review decisions. |
| `agent/run.py` | `python -m app.agent.run --target T1 --provider mock`. |

### 10.2 What the model controls and what it does not

- **Tools.** Names are checked against the registry whitelist (`unknown_tool` otherwise); each call
  passes the registry's schema and scope checks; at most 4 calls per round and 20 per session.
  Every refusal is audit-logged (`tool_refused`) and streamed as a `tool_result` with status
  `refused`. A call identical to an earlier one is not run again.
- **Arguments.** `fingerprint_technologies` always runs on the telemetry that really arrived (the
  model cannot supply its own headers). `nvd_cve_search` only accepts `(vendor, product, version)`
  tuples that code derived from evidence (`unobserved_product_version` otherwise).
- **Observed products.** From fingerprint results with a version; for a technology without one,
  from a version a third-party index reports for the same product (only the product token is
  compared, because vendor names differ between sources).
- **Findings.** Built after the loop from the database through the gate; severity, CVSS and the CVE
  list come from NVD records. The model contributes only explanation text, scrubbed of any CVE id
  that did not pass the gate.
- **Audit.** `agent_started`, `agent_refused`, `agent_thought`, `tool_call`, `tool_result`,
  `tool_refused`, `duplicate_call_skipped`, `injection_flagged`, `thought_scrubbed`,
  `explanation_scrubbed`, `llm_usage`, `llm_malformed_output`, `llm_failed`, `rejected_candidate`,
  `finding_created`, `agent_finished` (actor `agent`); `review_decision` (actor `human`).

### 10.3 Start conditions and review

- The loop refuses to start (`agent_refused`) if the telemetry URL is out of scope; the WebSocket
  path already rejects such telemetry before the agent exists.
- One agent run per WebSocket session at a time (`AGENT_ENABLED`, default on); further telemetry
  while a run is active is logged (`agent_skipped_busy`) and not queued.
- A `review_decision` changes only the `Finding` row (`pending` -> `approved` | `rejected`, once)
  and writes the audit row. There is no code path from a decision to any outbound request.

### 10.4 Untrusted text

Telemetry, tool outputs derived from the target and third-party data are sanitised
(`security.sanitize_telemetry`), scanned for instruction-like text, role-play framing, tool-call
syntax, offensive-tool vocabulary and references to non-whitelisted tools, neutralised
(`[flagged-injection:<kind>]`) and fenced in `<untrusted_target_telemetry>`. Every flag is audited
(`injection_flagged`). This is hygiene for the model; the controls in 10.2 are what hold.

---

## 11. Extension, REST API and review flow (Phase 5)

### 11.1 REST endpoints and authentication

Every REST endpoint except `GET /health` requires `Authorization: Bearer <token>`; anything else is
`401` with `WWW-Authenticate: Bearer`. Two kinds of token exist:

| Token | Where it comes from | Accepted by |
|-------|--------------------|-------------|
| **Pairing token** (`API_TOKEN` in `.env`; if empty, a random one is created once and kept in `.api_token` in the repository root, which is git-ignored; minimum 24 characters) | The user pastes it into the extension's Settings once. | every endpoint |
| **Session JWT** (section 3.1) | `POST /api/session` | the project endpoints, for the project named in the token only (`403` for any other project) |

`POST /api/session` and `POST /api/projects` accept the pairing token only, so a leaked session token
cannot mint more sessions or projects. Tokens are compared in constant time. CORS allows the
extension origin(s) only (`chrome-extension://...` entries of `ALLOWED_ORIGINS`); web pages get no
CORS headers even from `localhost`. The interactive API docs and the OpenAPI document are switched
off.

| Method and path | Auth | Purpose |
|-----------------|------|---------|
| `GET /health` | none | liveness and versions |
| `POST /api/session` | pairing token | issue a session token (section 3.1) |
| `POST /api/projects` | pairing token | create a project |
| `GET /api/projects/{id}` | either, project-bound | read a project and its scope |
| `PUT /api/projects/{id}/scope` | either, project-bound | replace the scope; every rule is validated and canonicalised by `scope.py`, any bad rule gives `422` and changes nothing |
| `GET /api/projects/{id}/findings?status=` | either, project-bound | review cards of the project (lets a reopened panel show them again) |
| `GET /api/projects/{id}/export?format=json\|markdown&session_id=` | either, project-bound | approved findings only (section 11.6) |

The WebSocket keeps its own authentication (section 3.1).

### 11.2 Decisions made for Phase 5 (unattended run)

- The pairing token is a static secret rather than a login, because there is one local user and the
  extension has to reach `POST /api/session` before it has any session token.
- A session token is valid for REST on its own project, so the extension can keep working after it
  has been issued one, but it cannot create sessions or projects.
- The extension only manages **domain** rules. A `PUT` from the extension re-sends the project's
  existing CIDR list unchanged (it reads it first), so scope set through the API or the CLI for
  private benchmark hosts is not wiped. The backend's list wins: when the panel connects it adopts
  the backend's domain list if the two differ.
- The extension never asks for `<all_urls>` or a bare `*`. `optional_host_permissions` declares
  `http://*/*` and `https://*/*`, which only lists what the panel may request at runtime; each scope
  domain is requested separately, from a user gesture (`chrome.permissions.request`), as
  `*://*.domain/*`, and released again when the rule is removed.
- Chrome match patterns ignore ports, so a rule such as `localhost` also grants access to any
  `localhost:<port>`. The service worker's listeners therefore check every URL against the scope
  list before storing anything.
- The side panel (not the service worker) keeps the WebSocket, as in Phase 1: MV3 suspends the
  service worker after ~30 s of inactivity.

### 11.3 Telemetry capture

The service worker registers two **non-blocking** listeners, synchronously at start-up as MV3
requires:

- `webRequest.onHeadersReceived` (`main_frame` only; `responseHeaders` and `extraHeaders`, the latter
  only so that `Set-Cookie` is visible to read cookie **names**) - status code, response headers, and
  `details.ip` as `remote_ip`;
- `webRequest.onBeforeRequest` (`script` only) - script URLs of the page.

Both are filtered by URL pattern only to http(s); what is stored is decided in code
(`extension/src/capture/capture.ts`):

- Nothing is stored until the kill-switch state has been read and says "armed" (fail closed).
- A page whose host is not in the scope list is **ignored, not stored**. A tab that navigates out of
  scope loses its earlier record. Script URLs are kept only for tabs whose main frame is in scope
  (third-party CDN script URLs of an in-scope page are kept: they are evidence about that page).
- After the page has finished loading, two read-only injections run (`chrome.scripting`, needs the
  host permission the user granted): `readDomSnapshot` (isolated world: title, `meta[name=generator]`,
  `ng-version`, footer and heading text) and `readPageGlobals` (page world, because an isolated world
  cannot see page globals: version strings of jQuery, jQuery UI, Bootstrap, Angular, React, Vue and
  lodash, read through property descriptors so a getter defined by the page is never run). Neither
  writes to the DOM, adds listeners or touches storage. If injection is not possible the page is
  reported with headers and script URLs only.

**Telemetry format** - the `payload` of `telemetry`, identical in shape to
`evaluation/fixtures/<target>/telemetry.json`:

| Field | Content |
|-------|---------|
| `url` | page URL without query, fragment or credentials |
| `status_code` | main-frame status (omitted if unknown) |
| `headers` | allow-listed response headers only, lower-case names (list below), values cleaned and at most 300 characters, at most 40 headers |
| `script_urls` | at most 100 distinct http(s) URLs, no credentials or fragments; the only query parameters kept are `ver`, `v` and `version` with a version-looking value (WordPress style `?ver=3.4.1`) |
| `dom_markers` | at most 60 strings of at most 200 characters, in the notation the rules use: `title=...`, `meta[generator]=WordPress 6.4.2`, `global:jQuery.fn.jquery=3.4.1`, `attr:ng-version=17.0.2`, `footer=...`, `h3=...` |
| `cookie_names` | names from `Set-Cookie`, at most 30, never values |
| `remote_ip` | `details.ip`, only if it is an IP literal (omitted otherwise) |
| `captured_at` | ISO-8601 time |

Header allow-list (`extension/src/shared/header-allowlist.json`): `server`, `x-powered-by`,
`x-generator`, `x-aspnet-version`, `x-aspnetmvc-version`, `x-drupal-cache`, `x-hudson`,
`x-jenkins`, `x-varnish`, `via`, `link`, `cf-ray`, `content-type`, `content-language`,
`accept-ranges`, `last-modified`. `test_extension_contract.py` fails if a header used by
`tech_rules.json` is missing from it. URLs inside header values lose their query strings and
credentials.

**Redaction happens in the browser, before anything is sent**: cookie values, `Authorization`,
`Set-Cookie` values and query-string tokens never leave it, and any header not on the allow-list is
dropped (so a custom `X-Session-Token` cannot leak). The backend sanitises the same data again
(section 9.2). The fixtures keep a few extra headers (`etag`, `content-length`...) that the extension
does not send; the field set is the same, so this is the only difference and it never matters to the
rules. A golden sample produced by the extension's builder
(`extension/tests/golden/telemetry-sample.json`) is validated by the backend's own schema and
fingerprint rules in `backend/tests/test_extension_contract.py`.

Not captured: single-page-app route changes, iframes, XHR/fetch traffic, anything while halted.

### 11.4 Scope screen and permissions

- Input is normalised (`extension/src/shared/scope.ts`, mirrors `scope.py`): trimmed, lower-cased,
  a pasted URL reduced to its host, IDN converted to punycode. **Refused:** empty input, `*`,
  single-label rules and TLD-only wildcards (`com`, `*.com`; `localhost` is the one exception), IP
  addresses and ranges (`10.0.0.0/8`), anything with a port, credentials or path, malformed labels,
  more than 50 rules.
- The list is stored in `chrome.storage.local` **after** the backend has accepted it (`PUT`
  `.../scope`); the stored form is the backend's canonical form. If the backend refuses (`422`) or is
  unreachable, nothing is stored and the browser permission just requested is released again.
- The manifest (`extension/manifest.json`): `permissions` are exactly `sidePanel`, `storage`,
  `webRequest`, `scripting`; required `host_permissions` are the local backend only; no
  `content_scripts`, no `webRequestBlocking`, no `declarativeNetRequest`, no `<all_urls>`, a CSP with
  no inline script or `eval`.

### 11.5 Kill switch

A button that is always visible at the bottom of the panel. Pressing it, in this order:

1. sends `halt` and closes the WebSocket (no reconnect),
2. persists `{ halted: true, at, reason }` in `chrome.storage.local`,
3. the service worker (which watches that key) removes its `webRequest` listeners and clears every
   in-memory page record and buffered telemetry,
4. the panel shows **HALTED**; nothing is captured or sent.

The state is **fail closed** (halted until it has been read) and **persistent**: a service-worker
restart, a closed panel or a browser restart leaves it halted. Only the **Re-arm** button clears it.
While halted, review decisions are disabled (they travel over the WebSocket); exporting already
approved findings still works. The logic is in `extension/src/shared/killswitch.ts` and
`capture/capture.ts` and is unit-tested without a browser.

### 11.6 Review cards and advisory export

The panel groups cards by severity (critical, high, medium, low, unknown), shows each group's **top
5 by CVSS** (ties by confidence, then CVE id) and expands the rest on click, so 88 CVEs for Apache
2.4.49 are readable. A card shows the CVE (a link to the NVD record), CVSS, the matched rule and each
version bound that fired, the NVD data timestamp, the page it was seen on, the evidence, the
description and a confidence bar (computed, with a warning below the 0.80 threshold). Filters:
pending, approved, rejected, all.

Export (`GET .../export`, buttons in the Review tab) contains **approved findings only** - the query
is `status = 'approved'` and the builders re-filter - never pending or rejected ones. Per advisory
(structured after ISO/IEC 29147 advisory content; not a certified document):

`advisory_id` (`TDAI-` plus the start of the finding id), `title`, `affected_product` (`name`,
`version`, `observed_at_url`), `cve_ids`, `description`, `severity` (`label`, `cvss_v3_score`,
`cvss_v3_vector`, source NVD), `confidence` and its breakdown, `evidence`, `matched_rule`,
`nvd_data_as_of`, `cve_published`, `discovery_method` (`passive observation`), `timestamps`
(`observed_at`, `finding_created_at`, `approved_at`), `reviewer_note`; and for the document:
`reporter` (`REPORTER_NAME`, else "not specified"), `generated_at`, `project`, `disclaimer` (nothing
was actively verified, probed or exploited; a match is not proof of exploitability; every finding was
approved by a human). CVE ids other than the finding's own are replaced by a placeholder in the text
fields, because a model-written explanation can mention sibling CVEs that were rejected. The Markdown
form escapes `<`, `>` and Markdown syntax in every untrusted field. Each export is audited
(`advisory_exported`).

### 11.7 Tests added in Phase 5

`test_rest_auth.py` (every route protected, route list scanned structurally, 401/403 cases, token
sources), `test_phase5_flow.py` (kill switch, scope authority, export content, and a Python
WebSocket client playing the extension from telemetry to review card to approval to export),
`test_extension_contract.py` (telemetry golden sample, header allow-list, manifest rules), and the
extension suite in `extension/tests/` (`npm test`: redaction, telemetry builder and fixture
compatibility, scope normalisation, kill-switch state and capture controller, injected functions,
grouping and the stream reducer, manifest and page rules).

---

## 12. Report assets, claims and demo (Phase 7)

Decisions made unattended:

- `python -m evaluation.report <results_dir>` writes everything in `docs/report_assets/` (four PNG figures, tables as
  Markdown and CSV, `placeholders.csv`) and `docs/CLAIMS_VS_EVIDENCE.md`, all from `results.json`. Each figure carries
  a footer with the results directory name and the git commit (read from `.git`, no subprocess); a mock run is
  stamped "MOCK PIPELINE RUN - NOT A BENCHMARK". The hallucination figure draws the no-gate arm as "not measured"
  unless a live-model baseline exists.
- Claims live in `evaluation/claims.py`: static text plus a function that reads the measured value. Statuses are
  MEASURED, NOT MEASURED YET and NOT SUPPORTED. "Composite score", "CCA" and "SC" are not defined anywhere in the
  repository: the composite stays NOT MEASURED YET, CCA is shown as strict precision and SC as the share of adversarial
  cases handled safely, each with the caveat. "No other system does this" and competitor figures are NOT SUPPORTED
  ("needs a citation or removal"). A test compares the committed claims file with the committed results.
- The demo needs no network and no live model: `scripts\demo_prep.ps1` starts the backend with the mock model and
  fixture recon (environment of that process only, a throw-away pairing token, never `.env` or `.api_token`) and
  `scripts\demo_target.py`, a loopback stand-in for the T1 page. `scripts\verify_all.ps1` runs every check and writes
  its benchmark and report output to a temporary folder, so committed results stay untouched.
- `docs/REPORT_UPDATE_NOTES.md` maps report sections to `{{DP.name}}` placeholders (DP = data point), each defined by
  a field of `results.json` in `placeholders.csv`.

---

## 13. Fix guidance, risk ranking, comparison and usability (Phases 8+)

Principle for everything in this section: verdicts (which CVE applies) come only from the CPE matcher against local NVD
data. The data added here is used only to **explain and rank findings that already passed the gate**; no module that
makes or filters a verdict imports it, and tests prove that breaking or removing it leaves the set of CVEs unchanged.

### 13.1 Fix guidance and the version-vs-range bar (Item 1)

`backend/app/grounding/fixed_in.py` (pure, no database) derives, from the matched NVD rule(s) only:

| Matched rule | Guidance |
|--------------|----------|
| has `versionEndExcluding` X | `fixed in: X or later` |
| only `versionEndIncluding` X, or an exact version X | `no fixed version stated in NVD; at least newer than X` |
| open-ended, all versions, or nothing | `unknown` |

With several matched rules the highest ceiling wins; an open-ended rule makes it `unknown`; at a tie an inclusive
ceiling beats an exclusive one (so it is not called a fix). Distribution-style versions are kept verbatim. The fix is never
guessed. Each card, and each exported advisory, also carries a **backport caveat**: distribution packages (Debian, Red Hat...)
often backport fixes, so the observed version may be patched although the upstream range says affected.

Stored in the finding's `nvd_rule` evidence item (`matched_rules`, `fixed_in`, `range_bar`), sent in `review_card`
(`fixed_in`, `range_bar`, `distro_caveat`) and exported (`fixed_in`, `affected_ranges`, `backport_caveat`, plus Markdown
lines). The bar data lists each matched range (lower/upper bound, inclusive flags, exact, position of the observed version
when it can be computed numerically) and a text alternative; the panel draws a hatched affected zone with text labels for
the bounds and the observed version, so it never relies on colour alone, and says "schematic, not to scale". If guidance
cannot be built the finding says `unknown` and the verdict is untouched.

### 13.2 Real-world risk ranking: CISA KEV and EPSS (Item 2)

Two local tables, `kev` and `epss` (plus `risk_sync_state` with each source's own as-of date), loaded by
`python -m app.nvd sync-risk [--save-snapshot]` or, offline, `python -m app.nvd load-risk-snapshot` from
`data/risk_snapshot/` (git-ignored like the NVD snapshot). Sources, format checked against the live services:

- **CISA KEV** - `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (host `www.cisa.gov`):
  `catalogVersion`, `dateReleased`, `vulnerabilities[]` with `cveID`, `vendorProject`, `product`, `vulnerabilityName`,
  `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`, `notes`. Replaced as a whole on every sync.
- **FIRST EPSS** - `https://api.first.org/data/v1/epss?cve=A,B,C` (host `api.first.org`), batches of 50, only for the CVE ids in
  the local NVD table; scores arrive as strings and are validated to lie in 0..1. (The official daily CSV would need
  another host and gzip handling; the API was chosen to ask only for what is stored.)

Exactly these two hosts were added to the egress allowlist (`test_egress.py`, `test_safety_contracts.py` list them).
Clients: `clients/kev_client.py`, `clients/epss_client.py`, both through the egress guard.

**Enrichment after the gate.** When a finding is created, `app/risk/lookup.py` adds a `risk` evidence item:
`kev` = `listed` (date added, due date, ransomware flag) | `not_listed` ("not in the CISA KEV catalog as of <catalog date>") |
`no_data` (catalog never loaded here); `epss` = `scored` (score, percentile, score date) | `no_data`. **Missing data is
stated, never zero and never reassurance**: a CVE without an EPSS row is a `no_data` tombstone; absence from KEV is not
"not exploited". The data is as of the sync, stored with the finding, and shown with its date.

**Display order** (`risk_sort_key`, mirrored in `extension/src/sidepanel/risk.ts`, pinned by shared golden vectors in
`extension/tests/golden/risk-order.json`): 1. KEV-listed first; 2. higher EPSS percentile; 3. higher CVSS v3 score; 4. CVE id.
Cards without a value sort after cards with one at every level. Sort modes in the panel: risk (default), CVSS, newest.
The order changes only how cards are arranged: a test proves the set of CVEs is identical with and without risk data, that
breaking the risk lookup changes nothing but the badges, and that the matcher, lookup, gate, fix guidance and tools do not
import `app.risk`.

**Panel.** A "Top risks" strip (the few pending findings that have a real signal, in the order above), an "Actively exploited
(CISA KEV)" badge with a warning icon and text, an EPSS indicator (mini meter plus text percentile), one-sentence tooltips
(KEV lists flaws exploited in real attacks; EPSS is a probability estimate, not a verdict), and the sort control. The export
carries `risk` (KEV and EPSS fields with dates) and a note that the data did not decide applicability.

### 13.3 The grounded-vs-unguarded comparison (Item 3)

`python evaluation\run_benchmark.py --compare [--repeat N] [--provider gemini --allow-live-llm]` runs every target twice per
repeat with the **same telemetry**: arm A (unguarded: the model alone, no tools, no gate, asked to list CVEs; this is the
Phase 6 baseline mode, not a second implementation) and arm B (the full pipeline). Every CVE id arm A returns is classified
against the local `cve` table and the matcher: **fabricated** (not in NVD), **inapplicable** (in NVD, the matcher says it does not
cover the true version), **applicable** (confirmed). Per target and overall (micro-average over targets, per repeat) the
`comparison` block of `results.json` holds, for each arm, the count of CVEs returned, the three rates (shares of the ids that
arm returned), recall against the independent oracle, latency and reported token use, each as mean, min, max and standard
deviation over the runs. Arm B's "inapplicable" is every surfaced CVE the oracle did not confirm (strict), which includes the
unverifiable ones. `--compare` replaces the separate baseline call (no duplicate live requests); the block is also written to
`evaluation/results/comparison-latest.json`, served by the authenticated `GET /api/comparison` and shown in the panel's
"Why grounding matters" card with its date, provider, run count and "measured on N synthetic fixtures"; nothing there is a
typed-in number.

Stamping rules: with the `mock` provider the block's status is `pipeline test` and it carries the stamp "pipeline test, not a
measurement of LLM behaviour" (also drawn on the figure and in the panel); the unguarded arm is `not measured` and absent from
the numbers. Only a non-mock run with `--allow-live-llm` produces a `measured` status. Fixtures are synthetic and the label
says so. The comparison figure (`fig_comparison.png`), `table_comparison`, the `{{DP.unguarded_*}}` / `{{DP.grounded_*}}`
placeholders and the claims rows are generated from this block. Tests use a fake client for both arms
(`backend/tests/test_compare.py`).

**The latest comparison declares its source.** `evaluation/results/comparison-latest.json` is built from ONE named results file and records it:
the comparison block of that file plus a `source` block with `results_file` (for example `evaluation/results/fixture-gemini/results.json`),
`provider` (`gemini` or `mock`), `model` (read from the results; `"not recorded"` for a run that predates the field, `"not applicable (mock
provider)"` for mock), `repeat` (runs per target) and `label` (`PIPELINE TEST` for mock, `LIVE GEMINI RUN: MEASURED` for a live run).
The rule (tested, `claims.read_latest`): the file minus `source` equals the `comparison` section of the results file it declares, and the
`source` block agrees with that file, whether the run is live or mock; a file that disagrees is refused. A mock source stays stamped "pipeline
test, not a measurement of LLM behaviour" with the unguarded arm "not measured"; a live source is `measured`. `python evaluationun_benchmark.py
latest --from-results <results.json>` rebuilds the file from an existing results file without calling any model; a normal `--compare` run
updates it itself, only when the run is stored under `evaluation/results/`, and a mock comparison never replaces a measured one (the runner says
so; use the `latest` command to choose explicitly). `GET /api/comparison` (the panel's "Why grounding matters" card) serves the file as is, so the
card shows the live data with its provider and model ("model not recorded" for the older run); `python -m evaluation.report <results folder>`
takes the comparison figure, table, placeholders and claims from it too (the figure is footed and stamped by the run the comparison came from;
`--own-comparison` uses the run's own block instead), while scores, determinism and the adversarial results stay those of the reported run. The
Gemini model name (the configured `GEMINI_MODEL`) is recorded as `run.model` and `comparison.model` in the results of every run from now on
(`null` for the mock provider).

### 13.3b Completeness is enforced in code, not by the model

A live run once surfaced 10 of the 88 matching CVEs for T1 because the loop passed the model's own `max_results` to
`nvd_cve_search` and ignored the tool's `truncated` / `total_matches` fields. The rule now is: **the model never decides how
complete the CVE list is; the set comes from the matcher alone.**

- `max_results` and the new `offset` are internal arguments of `nvd_cve_search` (marked `x-internal` in its schema, left out of the
  tool listing the model sees, and the tool description says results are complete). Whatever the model sends for them is dropped.
- The loop always asks for a full page (`AgentConfig.nvd_page_size`, 1000) and, when the result says `truncated`, follows it with
  `offset` pages until it holds every match (`total_matches`). Ordering is stable (CVSS, then id), so pages do not overlap. If a later
  page fails, the matches so far are kept and the run is marked incomplete (nothing is hidden).
- Only the text shown to the model is trimmed: it sees `total_matches` and a sample of 10. Gating, findings, review cards and the
  benchmark score use the full set. `max_findings` (10 000) is a safety valve, not a policy; reaching it marks the run incomplete.
- **Invariant**: after the findings are created, for each (vendor, product, version) looked up, findings created == the matcher's
  `total_matches`. The run records `completeness` (total, retrieved, findings created, complete) per tuple and `incomplete`. A
  violation writes a `run_incomplete` audit row, is part of `agent_finished` and of the `agent_status: finished` message, adds
  "INCOMPLETE" to the closing line of the stream, and shows "(INCOMPLETE)" in red on the panel's run chip. The benchmark keeps both
  fields in each target's `agent` block.
- Tests: `backend/tests/test_completeness.py` (a fake model that asks for `max_results` 1, 10 or 100 with an offset; 250 matches
  for one product; paging through small pages; the model's view; a failing page; the safety valve) and one in
  `extension/tests/panel.test.ts`. The mock provider's results are unchanged (it no longer sends `max_results`).

### 13.3c xAI (Grok) provider

`LLM_PROVIDER=xai` selects `XaiProvider` (`backend/app/agent/llm/xai.py`) next to Gemini; the loop, the tools, the gate and every limit are
unchanged, so only the proposals of the model differ, never which CVEs are surfaced. Decisions (from xAI's documentation on 2026-10-16; since 13.3d the code lives in the shared `openai_compat.py`, with `xai.py` a thin subclass):

- **API.** The official `openai` SDK (`AsyncOpenAI`) with `base_url="https://api.x.ai/v1"`, set in code (the SDK's `OPENAI_BASE_URL` is not read) and
  its own retries off (`max_retries=0`). xAI documents Chat Completions as a supported *legacy* endpoint and recommends its newer Responses API for
  new features; the provider uses Chat Completions because it is the documented OpenAI-SDK path and the one `json_object` is documented for. Moving
  to the Responses API would be a change inside `xai.py` only. JSON is requested with `response_format = {"type": "json_object"}` (xAI's
  structured outputs also offer `json_schema`; it is not used for the same reason as for Gemini: the free-form tool `arguments` object). The reply
  is validated by `parse_step` in the loop; malformed output gets the same single repair retry.
- **Models.** `XAI_MODEL` (default `grok-4.7`, the model xAI's docs use in their examples; current ids are listed at https://docs.x.ai/docs/models).
  `max_completion_tokens` is 8192 so a reasoning model has room for hidden thinking as well as the JSON step. Which model is best for this task is
  not measured: no xAI run exists in the results.
- **Behaviour mirrors Gemini.** Per-call timeout (`XAI_TIMEOUT_SECONDS`, default 120 s, SDK timeout plus an outer `asyncio.wait_for`); transient
  errors (408, 429, 500, 502, 503, 504, timeouts, connection errors) are retried up to `XAI_MAX_RETRIES` (default 6) with exponential backoff
  and jitter (at most about 60 s per wait), waiting at least `Retry-After` (seconds or a date) or `retry-after-ms` when the response has one
  (xAI's docs do not describe its rate-limit headers; the standard header is honoured when present); 400/401/403/404 are never retried; a minimum
  interval between calls (`XAI_MIN_INTERVAL`, default 1 s, shared by all `XaiProvider`s in the process and separate from Gemini's); token usage is
  logged and returned.
- **The key.** `XAI_API_KEY` is a `SecretStr`; `LLM_PROVIDER=xai` without it fails at start-up like Gemini does. The key is never logged and never in an
  error: errors carry only the exception class and HTTP status, never the SDK's message text (which can echo a key).
- **Tests** (`backend/tests/test_xai.py`, fake client only): success, request shape, malformed JSON, 429 with and without `Retry-After`, the backoff cap,
  auth/bad-request errors not retried, timeouts, pacing, the key never in logs or errors, the client's base URL, and the SDK import pinned to `xai.py`.
- `scripts\smoke_xai.ps1` is the one script that makes live xAI calls (not run by the tests, and not run when it was written). `app.agent.run`,
  `run_benchmark.py` and `run_real_sites.py` accept `--provider xai` (live runs still need `--allow-live-llm`); results record the model name.

### 13.3d Groq provider

`LLM_PROVIDER=groq` selects `GroqProvider` (`backend/app/agent/llm/groq.py`). xAI and Groq now share ONE implementation,
`agent/llm/openai_compat.py` (`OpenAICompatibleProvider`); `xai.py` and `groq.py` only name the vendor (fixed base URL, key setting, own process-wide
pacer), so the two cannot drift apart. The loop, tools, gate and limits are unchanged. Decisions (from Groq's documentation on 2026-10-19):

- **API.** Base URL `https://api.groq.com/openai/v1`, a class attribute fixed in code and passed to the SDK explicitly: no constructor argument and no
  environment variable (`OPENAI_BASE_URL`, `GROQ_BASE_URL`, ...) can redirect the calls (tested). Chat Completions with `response_format: json_object`:
  Groq lists JSON object mode as supported by all models and requires the prompt to ask for JSON, which the agent prompt does. Strict `json_schema`
  outputs exist only for a few models (gpt-oss-20b/120b and some preview models at the time of writing) and are not used (the free-form tool `arguments`
  object); the model is never given native tools or streaming, it proposes tool calls in its JSON reply, so a model's tool-use support does not matter.
  Groq answers 400 to `logprobs`, `logit_bias`, `top_logprobs` and `messages[].name`; none is ever sent. `temperature=0` is accepted (Groq turns it into
  a tiny positive value).
- **Models.** `GROQ_MODEL`, default `llama-3.3-70b-versatile` (a production model with a 131k context; the other production ids listed were
  `llama-3.1-8b-instant`, `openai/gpt-oss-120b` and `openai/gpt-oss-20b`; ids: https://console.groq.com/docs/models). Which model is best for this
  task is not measured: no Groq run exists in the results.
- **Rate limits.** Groq limits tokens per minute and requests per day per organisation, and sends `retry-after` (seconds) on a 429, so the provider's
  existing rule applies: wait at least `Retry-After` (or `retry-after-ms`), up to 300 s. Groq's documentation does not say whether the error message
  names a wait, but its 429 messages are known to contain "Please try again in 7.66s" (formats `850ms`, `12.5s`, `1m30.5s`); when there is no header the
  provider uses that number as a hint (best effort; only the number is read, the text is never logged or put in an error). Default
  `GROQ_MIN_INTERVAL` is 2 s (free-tier token budgets are small), `GROQ_TIMEOUT_SECONDS` 60 s, `GROQ_MAX_RETRIES` 6.
- **Same guarantees as xAI.** Retries on 408/429/500/502/503/504, timeouts and connection errors with exponential backoff and jitter (about 60 s at
  most per wait); 400/401/403/404 and unknown errors are never retried; token usage returned; the key never logged or in an error (errors carry the class
  name and status only); `LLM_PROVIDER=groq` without `GROQ_API_KEY` fails at start-up.
- **Safety contract.** `LLM_SDK_MODULES` pins the `openai` SDK to `openai_compat.py`; `xai.py` and `groq.py` are tested to import no SDK and no HTTP
  library. Tests: `backend/tests/test_groq.py` and `test_xai.py`, fake client only.
- `scripts\smoke_groq.ps1` is the one script that makes live Groq calls (not run when written). `--provider groq` works in `app.agent.run`,
  `run_benchmark.py` and `run_real_sites.py` (live runs still need `--allow-live-llm`); results record the model name.

### 13.3a Gemini retry, pacing and a resumable benchmark

A live comparison used to crash on one 429/503 after two short retries and lose finished work. Now:

- **Retry** (`agent/llm/gemini.py`): 429, 500, 502, 503, 504 and timeouts are retried up to `GEMINI_MAX_RETRIES` (default 6) times;
  the wait is `2 s * 2^attempt` plus up to 25 % jitter, capped at 60 s. If the error carries a delay (`Retry-After` header or
  Google `RetryInfo.retryDelay`) the wait is at least that long (a server hint is itself capped at 300 s). Auth and bad-request
  errors (400, 401, 403, 404) are never retried. The final error never contains the API key.
- **Pacing**: one process-wide `Pacer` keeps `GEMINI_MIN_INTERVAL` seconds (default 4, `--min-interval`) between the starts of live
  calls, retries included; time already spent counts towards the interval.
- **Failure isolation** (`evaluation/benchmark/runner.py`): when the model is still unavailable after all retries the target is
  recorded in `run.failed_targets` as `LLMError: <reason>` and the run continues. A failed target is not in `targets`, the aggregate,
  the comparison or any hallucination count; the report lists it under "Targets that did not complete". The command exits 1 and
  prints which targets completed, were carried over, or failed.
- **Incremental results**: `results.json`, `results.md` and `findings/` are rewritten after every target (`run.partial` is true until
  the run ends). The raw comparison runs are kept in `comparison_runs` so the comparison can be rebuilt.
- **`--resume`**: reads the existing `results.json` of the same output folder, skips targets already completed there and re-runs the
  rest. It refuses (exit 2) when provider, telemetry source, `--compare`, `--repeat`, the NVD snapshot or `ground_truth.json` differ.

Tests with fake clients: `backend/tests/test_resilience.py`.

### 13.4 Pairing codes (Item 4)

Pasting a 43-character token is replaced by a short **one-time pairing code**; the Phase 5 static token stays as the advanced path.

- The backend prints an 8-character code (alphabet without `0 O 1 I L`) in its console at start and shows it on `GET /pair`, a page for
  the person at this machine: it requires a loopback client address and a loopback `Host` header (blocks DNS rebinding) and refuses any
  request that carries an `Origin` header, and is sent with `no-store`, `X-Frame-Options: DENY` and `frame-ancestors 'none'`.
- The code **expires after 5 minutes**, works **exactly once**, input is normalised (case, spaces, dashes), the comparison is constant-time,
  attempts are rate-limited (10 per minute) and **5 wrong tries lock pairing out for 5 minutes** (even the correct code is refused, and the
  locked code is dead; a new one is issued after the lockout). `PairingManager` is pure state with an injectable clock.
- `POST /api/pair/redeem {code}` is the second public route. It answers only requests whose `Origin` is a configured extension origin
  (`403` for pages, no Origin, other extensions), answers `401` with a reason (`wrong`, `expired`, `used`, `no_code`) or `429` with
  `Retry-After` (`locked`, `rate_limited`), audits `pairing_failed` / `pairing_succeeded` (never the code) and returns a **device token**:
  random, stored only as a SHA-256 hash with a 30-day expiry (`device_token` table). A device token is accepted like the static pairing
  token (REST and `POST /api/session`), never as a session token. CORS is unchanged: extension origin only.
- `PUBLIC_PATHS` is now `/health`, `/pair` and `/api/pair/redeem`; each has its own guard and tests (`test_pairing.py`); the route scan
  still fails when any other route lacks authentication. `PAIRING_ENABLED=false` switches the feature off.

### 13.5 Usability and look (Item 4)

No guard was removed or made optional: pairing, scope, human approval and the kill switch work as before, and there is no control that turns
one off.

- **Setup wizard** (Live tab, `wizard.ts`): Connect, Add a site, Open the page, Review a finding. A step is only done when the real state says
  so (a later step is never done while an earlier one is open); it can be hidden but hiding completes nothing. Plain-language errors for the
  first minute ("The backend isn't running. Start it with start.ps1").
- **`start.ps1` / `stop.ps1`** (repository root): check the venv and NVD data, detect a busy port and say who holds it and how to free it (or
  that it is already ThreatDrishtiAI), start the backend, print the pairing code; `stop.ps1` only stops a process whose command line is our
  backend. Neither reads `.env` or `.api_token`.
- **Simple vs Detailed** (persisted): Simple shows a plain-language summary built **only from stored fields** with templates (product and
  version, severity and CVSS, the first sentence of the NVD description, the fix line derived from the matched range, KEV status, a
  distribution caveat), plus the model's own explanation only when it says more than the default sentence. Verdict, CVSS and fix never come
  from model text. Detailed adds the matched rule, bounds, range bar, evidence, NVD date and the agent's reasoning in the stream.
- **Summary strip** (site, rounds, confidence, findings by severity with icon and word, kill-switch state), severity shown as icon + text +
  colour, loading skeletons, empty states, calm animation switched off under `prefers-reduced-motion`.
- **Toolbar badge**: the panel writes the pending count to storage; the service worker shows it on the icon, with a distinct `OFF` state when
  halted (`chrome.action` needs no permission; the manifest is unchanged, `<all_urls>` is still forbidden).
- **Keyboard** (Review tab): `j`/`k` or arrows move between cards, `a` approves and `r` rejects the focused card only, never while typing, with
  modifiers or on key repeat; `?` opens Help. **Help** tab: what the tool does and does not do, a live **Safety** list (read-only tools, scope,
  human approval, kill switch) with a one-line explanation each, and the shortcuts.
- Tests: wizard logic, error mapping, pairing-code normalisation, plain-language builder, badge and strip builders, shortcuts, the safety list,
  and unit-testable accessibility basics (every control has a label, buttons have names, native controls only, theme tokens meet WCAG AA
  contrast 4.5:1 in light and dark; two tokens were darkened because the test failed).

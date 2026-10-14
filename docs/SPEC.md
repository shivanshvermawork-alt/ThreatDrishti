# ThreatDrishtiAI - Specification

Status: **v0.1 (Phase 0)**. Code in Phases 1-5 conforms to this document; if code and spec disagree,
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
7. [Planned benchmark](#7-planned-benchmark)
8. [Safety contract](#8-safety-contract)
9. [Appendix: scope semantics, authentication, limitations](#9-appendix)

---

## 1. Loops and trust zones

### 1.1 The three loops

**Watcher (extension).** Runs in the browser while the user browses. It observes what the browser
already fetches - response headers via `webRequest`, script `src` URLs and a few DOM markers
(`<meta name="generator">`, well-known globals' version strings) - drops anything outside the
project's scope, strips cookies and authorization values, and streams `telemetry` messages. It never
initiates a request of its own; if the user does not load a page, the Watcher sees nothing.

**Reasoner (backend).** A bounded ReAct loop (Phase 3): *Thought -> Action -> Observation*. The LLM
may only choose among the four whitelisted tools (section 2); every call is validated against the
tool's input schema and the project scope before it runs. The loop stops when evidence-based
confidence reaches 0.80 for every open hypothesis, or after 5 rounds (section 6). The Reasoner
produces *explanations*; it does not decide whether a CVE applies (section 5).

**Reviewer (human + extension UI).** Every candidate finding is rendered as a review card. Nothing
becomes `approved` without an explicit `review_decision` from the human. Rejections are kept and
logged. Only approved findings are exportable.

### 1.2 The five trust zones

| Zone | Contents | Trust | Rule |
|------|----------|-------|------|
| **Z1 Target** | The inspected website, its servers, headers, scripts, DOM | **Hostile.** Assume it contains prompt-injection text and tries to confuse tooling. | All of its data is untrusted input. It is sanitized, fenced in `<untrusted_target_telemetry>` tags before reaching an LLM, and never executed or rendered as HTML. |
| **Z2 Browser / extension** | Content capture, service worker, side-panel UI | **Low-to-medium.** Runs next to Z1 in the user's browser. | The backend re-validates everything the extension sends (schema, scope, sequence). The UI renders server text with `textContent`, never `innerHTML`. |
| **Z3 Backend core** | FastAPI app, auth, scope validator, tool registry, CVE matcher, confidence calculator, SQLite audit log | **Trusted.** The only zone that enforces policy. | Authenticates sessions, enforces scope, owns the verdict rule, writes the append-only audit log. |
| **Z4 Model** | Google Gemini (or the offline mock) | **Untrusted for decisions.** Advisory only. | Receives sanitized data only. Its output is parsed as a *proposal*: it can pick whitelisted tools and write explanations; it cannot add a CVE, set a confidence, or approve a finding. |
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
- Every output has `status` (`ok` | `not_implemented` | `error`) and an optional `message`. In Phase 1
  all four return `status = "not_implemented"`.

### Tool: `fingerprint_technologies`

Identify web technologies and versions from telemetry the browser already captured.

| | |
|---|---|
| **Input** | `url: str` - page URL (must be in scope). `headers: dict[str,str]` - sanitized response headers. `script_urls: list[str]`. `dom_markers: list[str]` - e.g. `meta[generator]=WordPress 6.4.2`. |
| **Output** | `technologies: list[{ name: str, version: str\|null, category: str, cpe_candidate: str\|null, evidence: list[{ source: "header"\|"script"\|"dom", detail: str }] }]` |
| **Reads** | Only its own input plus a bundled local signature file. |
| **Network** | **Sends no packets to the target** - and no packets at all. Pure local computation over data already in memory. |

### Tool: `crt_sh_lookup`

List hostnames and certificates that Certificate Transparency logs have recorded for a domain.

| | |
|---|---|
| **Input** | `domain: str` - registrable domain or host (must be in scope). |
| **Output** | `subdomains: list[str]` (de-duplicated, scope-filtered), `certificates: list[{ id: int, common_name: str, name_value: str, issuer: str, not_before: datetime, not_after: datetime }]`, `queried_at: datetime`. |
| **Reads** | crt.sh public Certificate Transparency search (`https://crt.sh/`), via the approved client module `backend/app/clients/crtsh_client.py` (does not exist until Phase 2). |
| **Network** | **Sends no packets to the target.** The only request goes to crt.sh; the target's domain appears solely as a search term. |

### Tool: `exposure_lookup`

Report what Shodan or Censys have *already indexed* for a host. This is a database read, not a scan.

| | |
|---|---|
| **Input** | `host: str` - IP address or hostname (must be in scope). `provider: "shodan"\|"censys"\|"auto"` (default `auto`). |
| **Output** | `ip: str\|null`, `provider: str`, `last_seen: datetime\|null`, `services: list[{ port: int, transport: "tcp"\|"udp", service: str\|null, product: str\|null, version: str\|null, cpe: str\|null }]`, `note: str\|null`. Provider-supplied vulnerability lists are **dropped** (they are not NVD-matched; see section 5). |
| **Reads** | Shodan / Censys REST APIs via approved client modules `backend/app/clients/shodan_client.py` and `censys_client.py` (Phase 2). |
| **Network** | **Sends no packets to the target.** Requests go only to the provider's API; the data describes what the provider saw earlier. |

### Tool: `nvd_cve_search`

Return CVEs whose NVD configuration data covers a product and version, using the verdict rule.

| | |
|---|---|
| **Input** | `vendor: str`, `product: str`, `version: str`, `max_results: int` (1-100, default 25). Values are normalized to lowercase CPE tokens. |
| **Output** | `matches: list[{ cve_id: str, cvss_v3_score: float\|null, severity: str\|null, published: datetime, summary: str, matched_criteria: str, version_range: { start_including, start_excluding, end_including, end_excluding: str\|null } }]`, `nvd_data_as_of: datetime\|null`. |
| **Reads** | The local SQLite NVD 2.0 mirror only. Populated by a separate sync job (Phase 2) through the approved client `backend/app/clients/nvd_client.py`; the tool itself never calls NVD. |
| **Network** | **Sends no packets to the target and none at all** - local database query. |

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
| `telemetry` | C -> S | `{ url: str, status_code?: int, headers?: {str:str}, script_urls?: [str], dom_markers?: [str], captured_at?: datetime }` |
| `telemetry_ack` | S -> C | `{ ref_seq: int, audit_id: int }` - telemetry was in scope and written to the audit log. |
| `agent_thought` | S -> C | `{ round: int, text: str }` (Phase 3) |
| `tool_call` | S -> C | `{ call_id: str, round: int, tool: str, arguments: object }` (Phase 3) |
| `tool_result` | S -> C | `{ call_id: str, tool: str, status: str, result: object }` (Phase 3) |
| `review_card` | S -> C | `{ finding_id, title, severity, cve_id?, confidence, confidence_breakdown, evidence: [...], status }` (Phase 3/4) |
| `review_decision` | C -> S | `{ finding_id: str, decision: "approve"\|"reject", note?: str }` (Phase 4; answered with `error: not_implemented` in Phase 1) |
| `error` | S -> C | `{ code: str, message: str, ref_seq?: int, details?: [...] }` |
| `heartbeat` | both | C -> S: `{}`. S -> C reply: `{ server_time }`. |

`hello_ack` and `telemetry_ack` are the two acknowledgements implied by the handshake and the
"accepted and acknowledged" requirement; the other nine types are the core set.

### 3.4 Error codes

`invalid_json`, `invalid_envelope`, `invalid_payload`, `session_mismatch`, `bad_sequence`,
`hello_required`, `duplicate_hello`, `unsupported_protocol`, `invalid_direction`, `out_of_scope`,
`message_too_large`, `idle_timeout`, `token_expired`, `not_implemented`, `internal_error`.

A protocol error never echoes the offending input back, only the field location and the reason.
After an error the connection stays open unless the code implies a close (`token_expired`,
`message_too_large`, `idle_timeout`).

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
> (Implemented in Phase 2. Specified here so nothing is built against a different assumption.)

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
5. **Anything the model proposes on its own is discarded.** If the LLM text mentions a CVE id that is
   not in the matcher's output, it is removed from the finding, and an audit-log entry
   `hallucinated_cve_dropped` is written. `Finding.cve_id` is only assigned from matcher output and
   must reference an existing row of the local NVD table.
6. Severity and score shown on a card are copied from the NVD record.

What the rule does **not** claim: that a match means the target is exploitable. It means the observed
version lies inside a range NVD lists as affected. Back-ported distribution patches, disabled
features and non-default configuration can make a match a false positive. This is why a human
approves every card.

---

## 6. Confidence and stopping

Confidence is **computed from evidence by code**. The LLM's own score is ignored (and not even
requested).

Four boolean indicators per finding:

| Indicator | Meaning | Weight |
|-----------|---------|--------|
| `product_identified` | The technology was identified from at least one observed signal. | 0.20 |
| `version_observed` | A concrete version string was observed (header, script URL, DOM marker, exposure data). | 0.25 |
| `cpe_range_match` | Exact vendor/product CPE equality **and** the version passed the range rule (section 5). | 0.35 |
| `exposure_confirmed` | Shodan/Censys independently reports the same product (and version, if known) on an in-scope host. | 0.20 |

`confidence = sum(weight * indicator)`, range 0.00-1.00. A CVE finding that is identified, versioned
and range-matched scores **0.80**; independent exposure confirmation takes it to 1.00. A candidate
without `cpe_range_match` can never be a CVE finding, whatever its score.

Stopping rule for the Reasoner:

- **Stop threshold: 0.80.** The loop ends when every open finding is at or above 0.80, or no open
  hypotheses remain.
- **Max 5 rounds.** One round = one LLM reasoning step plus the tool calls it requested (at most 4
  per round, 20 per session). Hitting the cap ends the session with the current findings, clearly
  marked below threshold. These limits are enforced by the loop, not requested of the model.

---

## 7. Planned benchmark

Goal (Phase 5): measure precision and recall of surfaced CVEs against a known ground truth, and show
that hallucinated CVEs are impossible by construction (expected: 0).

Five locally hosted staging targets with **pinned** versions, run in containers on the author's own
machine (Docker image tags are indicative and are finalized in Phase 5).

> **Every ground-truth entry below is a candidate written before the NVD database exists. All of them
> are to be verified against NVD in Phase 2.** Where the author was not certain, the entry is `TBD`.
> The expected set is only final once the matcher's output has been checked by hand against the NVD
> records.

| # | Target | Pinned versions | Expected CVEs (candidate) | Status |
|---|--------|-----------------|---------------------------|--------|
| T1 | Apache HTTP Server | httpd 2.4.49 (`httpd:2.4.49`) | CVE-2021-41773 | to be verified against NVD in Phase 2 |
| T2 | nginx | nginx 1.20.0 (`nginx:1.20.0`) | CVE-2021-23017 | to be verified against NVD in Phase 2 |
| T3 | Apache Tomcat | Tomcat 9.0.30 (`tomcat:9.0.30`) | CVE-2020-1938 (further entries TBD) | to be verified against NVD in Phase 2 |
| T4 | Static site on a current nginx serving old front-end libraries | jQuery 3.4.1, Bootstrap 3.3.7 | jQuery: CVE-2020-11022, CVE-2020-11023. Bootstrap: TBD | to be verified against NVD in Phase 2 |
| T5 | Control: fully patched, nothing known to be vulnerable | current stable nginx, jQuery 3.7.1 | none expected (any finding is a false positive to investigate) | to be verified against NVD in Phase 2 |

Notes:

- Staging targets live on the loopback/private network and are listed in the project scope as CIDRs
  or `localhost`; no third-party system is ever a target.
- Shodan/Censys do not index private staging hosts. How `exposure_lookup` is exercised for the
  benchmark (recorded fixtures vs. a publicly indexed host the author owns) is an **open decision for
  Phase 2**.
- Metrics: precision, recall and F1 of surfaced `cve_id`s vs. verified ground truth; hallucinated-CVE
  count (must be 0); rounds and tool calls per target; human approve/reject agreement.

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

### 9.3 Known limitations (Phase 1)

- `POST /api/session` and the project endpoints have no user authentication. The server is meant to
  bind to `127.0.0.1` for a single local user; CORS keeps other web origins from reading responses
  but is not an authorization mechanism. Do not expose the port.
- The audit log is append-only at the SQL-statement level. Someone with write access to the database
  file can still drop the table or replace the file; tamper-evidence (hash chaining) is future work.
- Version matching says "affected version", not "exploitable" (section 5).

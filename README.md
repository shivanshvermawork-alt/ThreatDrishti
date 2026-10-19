# ThreatDrishtiAI

A Chrome (Manifest V3) side-panel extension plus a FastAPI backend for **passive, read-only,
human-approved** web threat reconnaissance. The extension captures signals from pages you already
browse (headers, scripts, DOM markers) and streams them to the backend. A tool-restricted agent
fingerprints the stack and matches versions against a local NIST NVD database; every finding is a
review card that a human approves or rejects.

Safety is enforced in code, not prompts: the agent has exactly four read-only tools, targets are
checked against a server-side scope, and a CVE can only be shown if a deterministic version-range
match found it. Full design: [`docs/SPEC.md`](docs/SPEC.md).

**Status: Phase 5 done.** Spec, backend, local NVD mirror with a rule-based CPE version matcher,
the four read-only tools, the gated ReAct agent, authenticated REST, a Chrome extension that
captures in-scope telemetry passively and streams the agent live, human review cards with a kill
switch, and advisory export are working. Each phase has its own section below.

| Phase | Scope |
|-------|-------|
| 0 | Structure and written spec - done |
| 1 | Working skeleton - done |
| 2 | NVD sync + CVE matcher + `nvd_cve_search` - done |
| 3 | Recon tools (fingerprint, crt.sh, exposure), egress guard, fixtures - done |
| 4 | ReAct agent with the LLM (mock, Gemini, xAI Grok or Groq), gate, review cards - done |
| 5 | Full extension (passive capture, scope, kill switch, review UI), REST authentication, advisory export - done |
| 6 | Benchmark harness: Docker targets, independent ground truth, precision/recall, hallucination baseline, adversarial suite - done (Docker part run once with the mock model) |
| 7 | Report assets, claims table, demo script, verify-all script - done |

## Architecture

```mermaid
flowchart LR
    subgraph Browser["Chrome (your browser)"]
        W["Service worker<br/>observe-only webRequest<br/>scope filter + redaction"]
        P["Side panel<br/>live stream, review cards,<br/>kill switch, export"]
        W -- "telemetry (in-scope only)" --> P
    end
    subgraph Backend["FastAPI backend (127.0.0.1)"]
        A["Auth + scope validator"]
        L["ReAct loop<br/>max 5 rounds, 4 read-only tools"]
        G["CVE gate + matcher"]
        DB[("SQLite: NVD mirror,<br/>findings, append-only audit log")]
        A --> L --> G --> DB
    end
    M["LLM (mock, Gemini, xAI or Groq)<br/>advisory only"]
    X["NVD snapshot - crt.sh -<br/>Shodan/Censys (fixed hosts)"]
    P <-- "WebSocket + REST (bearer token)" --> A
    L <-- "sanitised, fenced data" --> M
    G --- X
    T["Target site"]
    T -. "the page you already load" .-> W
```

The backend never connects to a target. Targets only talk to your own browser; what the backend sees is the
redacted telemetry. Full design: [`docs/SPEC.md`](docs/SPEC.md).

## Quickstart

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1           # once: venv, dependencies, .env from the template
cd backend; ..\.venv\Scripts\python.exe -m app.nvd load-snapshot; cd ..    # NVD data from data
vd_snapshot (or run `sync`)
cd extension; npm run build; cd ..                              # then load extension\dist in chrome://extensions
powershell -ExecutionPolicy Bypass -File .\start.ps1           # starts the backend and prints a pairing code
# in the side panel: follow "Getting started" and type the code.  Stop later with .\stop.ps1
```

For a self-contained demo (mock model, fixture recon, a demo page) use `scripts\demo_prep.ps1` instead of `start.ps1`.

Then follow [`docs/DEMO.md`](docs/DEMO.md). To check everything at once:
`powershell -ExecutionPolicy Bypass -File .\scripts\verify_all.ps1`. Numbers: [`docs/RESULTS.md`](docs/RESULTS.md);
every claim and its status: [`docs/CLAIMS_VS_EVIDENCE.md`](docs/CLAIMS_VS_EVIDENCE.md).

## Safety model

What the system **cannot** do, and the test that fails if that changes:

| It cannot ... | Because | Proved by |
|---------------|---------|-----------|
| run any tool beyond four read-only ones | the registry refuses anything else and freezes at start-up | `backend	ests	est_safety_contracts.py` |
| send a packet to a target | only seven fixed API hosts are reachable, through one guard; no sockets, subprocesses or scanners in `backend/app` | `test_safety_contracts.py`, `test_egress.py` |
| act on a host outside the scope | scope is checked on every telemetry message and every tool call, by the backend | `test_scope.py`, `test_phase5_flow.py` |
| report a CVE the matcher does not support | findings are built from the database through the gate; model text is scrubbed | `test_agent_loop.py`, adversarial suite in `docs\RESULTS.md` |
| let the model set confidence or approve a finding | confidence is computed; only a human `review_decision` changes a finding | `test_agent_basics.py`, `test_agent_ws.py` |
| leak cookie values, tokens or custom headers | redaction and a header allow-list run in the browser | `extension	ests\redact.test.ts`, `telemetry.test.ts` |
| block or change a request, or ask for all sites | observe-only listeners; no `webRequestBlocking`, no `<all_urls>`, no extra permission | `extension	ests\manifest.test.ts`, `test_extension_contract.py` |
| export unapproved findings | the export query and builders only take `approved` | `test_phase5_flow.py` |
| keep working after the kill switch | listeners removed, socket closed, state persisted | `killswitch.test.ts`, `capture.test.ts`, `test_phase5_flow.py` |
| be used without the token | every REST route except `/health` needs it; a test scans the routes | `test_rest_auth.py` |

## Limitations (honest list)

- A match means "this version is in a range NVD lists as affected", not "exploitable". Back-ported patches,
  disabled features and distribution packaging can make it a false positive; some matches are **conditional** on a
  platform the system cannot see, and the card says so.
- The benchmark ran on **synthetic fixtures with a scripted (mock) model**; its numbers are a pipeline test, not a
  measurement of language-model behaviour. Not measured: a live model, the no-gate baseline, the Docker targets
  (run once with the mock model on 2026-10-15; no real-model run yet), human agreement, the extension in real Chrome.
- The ground truth shares its source (NVD) with the system and skips rules with non-numeric versions.
- Only full page loads of the main frame are captured (no single-page-app route changes, iframes or XHR); Chrome only.
- One local user: a static pairing token, no accounts, plain HTTP on loopback. Do not expose the port.
- The audit log is append-only in SQL, not tamper-evident; the NVD snapshot is a point-in-time copy.
- Confidence is a weighted evidence checklist, not a probability.


## Prerequisites

Windows 11, PowerShell, Python 3.11+, Node 18+, Chrome 116+. Docker is not needed.

## Setup (PowerShell, from the repository root)

```powershell
# 1. One-time setup: creates .venv, installs Python + npm dependencies, creates .env if missing
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

```powershell
# 2. Edit .env in VS Code. For now only JWT_SECRET matters; API keys can wait until later phases.
code .env

# Generate a secret and paste it after JWT_SECRET=
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

(If you leave `JWT_SECRET` empty the backend uses a random one and warns; sessions then end whenever
the server restarts, which is fine for a quick look.)

```powershell
# 3. Activate the virtual environment (this PowerShell window only)
.\.venv\Scripts\Activate.ps1
# If blocked:  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

```powershell
# 4. Check everything (optional but recommended)
pytest
ruff check .
```

```powershell
# 5. Start the backend and leave this window open
uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload
# Health check from another window:  Invoke-RestMethod http://127.0.0.1:8000/health
```

```powershell
# 6. Build the extension (in a second PowerShell window)
cd extension
npm run build
```

7. In Chrome open `chrome://extensions`, switch on **Developer mode**, click **Load unpacked** and
   select `extension\dist`.
8. **Pair the extension with the backend** (once). Every REST endpoint except `/health` needs a
   bearer token. Either set `API_TOKEN=` (24+ characters) in `.env`, or start the backend once and
   read the one it created:
   ```powershell
   Get-Content .\.api_token
   ```
   Click the ThreatDrishtiAI toolbar icon (pin it from the puzzle-piece menu if you cannot see it),
   open **Settings**, paste the token and press *Save and reconnect*. The status pill turns **green:
   Connected** and the four whitelisted tools appear under Session.

Bind address: keep the backend on `127.0.0.1` (SPEC section 9.3 and 11.1).

### Extension ID

`extension/manifest.json` contains a public `key`, which pins the extension ID to
`jobgkjliebahfknejfcfapcgimfhcpdp`. `.env.example` already lists that origin in `ALLOWED_ORIGINS`,
so no copy-paste of the ID is needed. If chrome://extensions shows a different ID, put
`chrome-extension://<that id>` in `ALLOWED_ORIGINS`.

## Trying the scope check by hand

The `default` project starts with an **empty scope, so all telemetry is rejected**. To see an
accepted telemetry message, put a domain you own or a lab host in scope:

```powershell
$token = (Get-Content .\.api_token).Trim()    # or the API_TOKEN from .env
Invoke-RestMethod -Method Put -Uri http://127.0.0.1:8000/api/projects/default/scope `
  -Headers @{ Authorization = "Bearer $token" } `
  -ContentType "application/json" `
  -Body '{"allowed_domains":["example.com"],"allowed_cidrs":["10.20.0.0/24"]}'
```

Only inspect systems you own or are explicitly authorised to test.

## Phase 2: local NVD database and the CVE matcher

Every CVE the system surfaces comes from a **rule-based CPE version-range match against a local
NVD database**. No model decides whether a CVE applies (SPEC section 5).

```powershell
# One-time: download CVEs for the benchmark products plus extras (about 5 minutes with NVD_API_KEY in
# .env, much longer without). --save-snapshot also keeps the raw JSON in data
vd_snapshot\.
cd backend
..\.venv\Scripts\python.exe -m app.nvd sync --save-snapshot
..\.venv\Scripts\python.exe -m app.nvd status
```

```powershell
# Ask the matcher about a version (reads the local database only)
..\.venv\Scripts\python.exe -m app.nvd lookup apache http_server 2.4.49
..\.venv\Scripts\python.exe -m app.nvd lookup apache log4j 2.17.1 --max-results 50
..\.venv\Scripts\python.exe -m app.nvd lookup apache http_server unknown   # -> needs_version

# Rebuild a database from saved snapshots without any network access
..\.venv\Scripts\python.exe -m app.nvd load-snapshot
```

- `app/clients/nvd_client.py` - the only NVD caller: API 2.0, `apiKey` header, pagination, rate
  limiting with backoff, timeouts.
- `app/grounding/versions.py` - version ordering (rules documented in the file and SPEC 5.7).
- `app/grounding/cpe_matcher.py` - pure matcher: ranges, exact versions, wildcards, OR/AND/"running
  on"/negate configurations, verdicts that name the rule and the bound that fired.
- `app/tools/nvd_cve_search.py` - the real tool over the local database.
- `app/grounding/explain_index.py` - optional FTS5 text index; explanation context only, never a verdict.
- Unknown or missing versions never match (`needs_version`). A product that was never synced reports
  `no_data`, which is not the same as "no vulnerabilities".

Tests: `pytest` runs unit tests on small **synthetic** fixtures (invented `acme` products and
`CVE-2099-*` ids) and, when `data
vd_snapshot\` exists, the **golden tests** in
`backend	ests\golden\` against the real data. Without a snapshot the golden tests skip and tell you
the command to create it. Candidate CVE ids live in `golden\expected_cves.json` ("TO BE VERIFIED
against NVD"); mismatches show up as xfail with the differences. After a run with a snapshot,
`backend	ests\golden\golden_report.md` holds the results table.

### Risk context: CISA KEV and EPSS

```powershell
cd backend
..\.venv\Scripts\python.exe -m app.nvd sync-risk --save-snapshot     # CISA KEV + EPSS for the CVEs in your local table
..\.venv\Scripts\python.exe -m app.nvd load-risk-snapshot            # offline: from data\risk_snapshot```

Cards then show an "Actively exploited (CISA KEV)" badge and an EPSS indicator, and are ordered KEV first, then EPSS,
then CVSS. This only orders and explains findings that already passed the matcher; it never adds or removes one, and
missing data is shown as "no data", never as "safe" (SPEC section 13.2).

## Phase 3: passive recon tools

Three tools that never send a packet to the target, each with an **offline fixture mode** (default)
and a **live mode**:

| Tool | What it does | Live source |
|------|--------------|-------------|
| `fingerprint_technologies` | Technologies and versions from headers, script URLs, `meta generator`, cookie names, DOM markers. No version in the evidence means no version in the output. | none (local rules in `backend/app/tools/data/tech_rules.json`) |
| `crt_sh_lookup` | Names and certificates from Certificate Transparency; every name tagged `in_scope` / `out_of_scope`, out-of-scope names are reported but never followed. | crt.sh |
| `exposure_lookup` | What Shodan InternetDB (free, no key), Shodan or Censys already indexed for an IP taken from the telemetry. No DNS resolution; private addresses are never sent out. Vulnerability hints are labelled third-party and never used as a verdict. | internetdb.shodan.io |

Every outbound call goes through `backend/app/clients/egress.py`, which only allows
`services.nvd.nist.gov`, `crt.sh`, `internetdb.shodan.io`, `api.shodan.io` and `search.censys.io`
(HTTPS, no redirects). `RECON_MODE=fixture|live` in `.env` (default `fixture`) picks the mode; every
tool result carries `source`, `mode` and `fetched_at`. The test suite blocks all non-loopback sockets
by default.

```powershell
cd backend
# Fixtures for the five benchmark targets live in evaluation\fixtures\T1 .. T5 (all synthetic)
..\.venv\Scripts\python.exe -m app.recon list
..\.venv\Scripts\python.exe -m app.recon fingerprint T1      # offline, no network

# LIVE (the only command here that goes online): record real crt.sh and exposure data for a target.
# It asks crt.sh and Shodan InternetDB only, never the target; the old files are kept as *.bak.
..\.venv\Scripts\python.exe -m app.recon record T1 --domain your-public-host.example --ip 203.0.113.10
```

## Phase 4: the ReAct agent

A Reason -> Act -> Observe agent over the four whitelisted tools. It stops when every hypothesis is
resolved (confidence >= 0.80 for what it found) or after 5 rounds, and it can never surface a CVE
that did not pass the NVD matcher.

- **The model only proposes.** Thoughts, which whitelisted tool to try next, and explanation text.
  Unknown tool names are refused and audit-logged; arguments go through the registry (schema and
  scope); `fingerprint_technologies` always runs on the telemetry that really arrived;
  `nvd_cve_search` only accepts version tuples that code derived from evidence.
- **Findings come from the database.** `app/grounding/gate.py` re-verifies every CVE id (from the
  model, the page, a third-party hint or the tool itself): it must exist in the local `cve` table
  and match an observed product and version by rule. Anything else is dropped and logged as
  `rejected_candidate`. Severity, CVSS and the CVE list are copied from NVD records.
- **Confidence is computed**, never asked for (weights in SPEC section 6).
- **Everything the target says is untrusted:** sanitised, scanned for injection phrases, fenced.
- **Over the WebSocket** (`AGENT_ENABLED=true`): in-scope telemetry starts a run; `agent_thought`,
  `tool_call`, `tool_result` and `review_card` stream back with ordered `seq` numbers;
  `review_decision` approves or rejects a finding (database and audit log only, no action on any target).

```powershell
cd backend
# Run the deterministic mock agent on a fixture target (no key, no network). Needs the NVD data:
# run `python -m app.nvd sync --save-snapshot` (or `load-snapshot`) first.
..\.venv\Scripts\python.exe -m app.agent.run --target T1 --provider mock
..\.venv\Scripts\python.exe -m app.agent.run --target T4 --provider mock --verbose
```

```powershell
# One REAL Gemini run on a fixture (needs GEMINI_API_KEY in .env; one of the two scripts that call an LLM)
powershell -ExecutionPolicy Bypass -File .\scripts\smoke_gemini.ps1 -Target T1

# The same with xAI (Grok): LLM_PROVIDER=xai needs XAI_API_KEY in .env (OpenAI-compatible API, https://api.x.ai/v1)
powershell -ExecutionPolicy Bypass -File .\scripts\smoke_xai.ps1 -Target T1

# The same with Groq: LLM_PROVIDER=groq needs GROQ_API_KEY in .env (OpenAI-compatible API, https://api.groq.com/openai/v1)
powershell -ExecutionPolicy Bypass -File .\scripts\smoke_groq.ps1 -Target T1
```

The CLI writes `pending` findings into the database under project `bench-<target>`. To try the
WebSocket path against fixtures, set `RECON_FIXTURE_TARGET=T1` in `.env` and put that target's scope
(see `evaluation\fixtures\T1\meta.json`) on a project.

## Phase 5: extension, review flow and export

The extension is now the whole front end: it watches pages **you** browse, but only for domains you
put in scope, and it never sends or changes a request.

**What it captures** (SPEC section 11.3): response headers (an allow-list only), script URLs, the
server IP (`remote_ip`), cookie **names**, and a few DOM markers (`meta generator`, page title, a
fixed list of library version strings). Cookie values, `Authorization`, `Set-Cookie` values, custom
headers and query-string tokens are removed in the browser before anything is sent. Pages outside
the scope are ignored and nothing about them is stored. The listeners are observe-only: there is no
`webRequestBlocking` and no `<all_urls>` permission (tests fail the build if either appears).

**Using it**

1. *Settings*: paste the pairing token (see Setup step 8).
2. *Scope*: add a domain (`example.com` covers its subdomains, `*.example.com` only subdomains).
   Chrome asks for access to that domain only. `*`, `*.com`, IP addresses and ranges are refused,
   and the backend re-validates every rule: it is the final authority. For the local benchmark hosts
   (private IPs) set the CIDRs through the API, see "Trying the scope check by hand".
3. Browse an in-scope site. *Live* shows the agent's thoughts, tool calls and results, the rounds
   used (x/5) and a confidence meter that moves each round.
4. *Review*: findings are grouped by severity; each group shows the top 5 by CVSS and expands on
   click. A card shows the CVE, CVSS, the version bounds that fired, when the NVD data was loaded,
   the page it was seen on and the evidence. **Approve** or **Reject**; nothing else happens.
5. *Export approved* (Markdown or JSON): an advisory document with approved findings only, in an
   ISO/IEC 29147-style structure (SPEC section 11.6), with a disclaimer that nothing was verified or
   exploited.
6. **Kill switch** (always visible): closes the connection, removes the capture listeners, clears
   in-memory telemetry and shows HALTED. It stays halted across restarts until you press Re-arm.

**Backend additions**: bearer-token authentication on every REST endpoint but `/health`, CORS for
the extension origin only, a `halt` message that cancels the running agent and writes an audit row,
`GET /api/projects/{id}/findings` and `GET /api/projects/{id}/export`, and review cards that carry
the matched rule and the NVD timestamp.

```powershell
# Extension: build, typecheck, unit tests (no browser needed)
cd extension
npm run build
npm run typecheck
npm test

# Look at the panel without Chrome or a backend (fake data; open http://localhost:5179/)
npm run preview
```

```powershell
# Backend tests for this phase
cd ..
.\.venv\Scripts\python.exe -m pytest backend\tests\test_rest_auth.py backend\tests\test_phase5_flow.py backend\tests\test_extension_contract.py
```

To see the whole flow without a live model: set `RECON_FIXTURE_TARGET=T1` in `.env` (the agent then
reads the fixture's recon data instead of the network), put `t1.staging.example.test` in the scope
and browse a page that is in scope. The mock model drives the agent; no key is needed.

## Phases 6 and 7: benchmark, report assets, demo

```powershell
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --repeat 2        # offline: fixtures + mock model -> evaluation\results\fixture-mock
.\.venv\Scripts\python.exe evaluation\run_benchmark.py docs               # refresh docs\RESULTS.md and the generated blocks
.\.venv\Scripts\python.exe -m evaluation.report evaluation\results\fixture-mock   # figures, tables, claims, placeholders -> docs\report_assets
powershell -ExecutionPolicy Bypass -File .\scripts\verify_all.ps1             # every check, one PASS/FAIL line each
```

**Real sites** (your own, or a testing site that explicitly allows it): copy `evaluation\real_sites.example.yaml` to `evaluation\real_sites.yaml`,
list the sites with their true components and `owner_permission`, then `python evaluationun_real_sites.py --dry-run` (no request) and
`python evaluationun_real_sites.py` (robots.txt, then one GET per site; or `--telemetry-source export` after
`python -m app.export_telemetry` from `backend\`). Results are labelled "real sites, N sites, not a benchmark of arbitrary sites" (SPEC 7.3).

The CVE list is never up to the model: `nvd_cve_search` always returns every match for an observed product and version
(the loop pages through it; `max_results` is internal), the model only sees a sample and the total, and a run whose findings
do not equal the matcher's total is marked INCOMPLETE in the audit log and the panel (SPEC 13.3b).

Data leaves the machine only through a provider module (`agent/llm/gemini.py`, or `agent/llm/openai_compat.py` with its thin `xai.py` and
`groq.py` subclasses; each SDK is imported in exactly one module), and only as sanitised, fenced telemetry and tool results. xAI (Grok) is selected
with `LLM_PROVIDER=xai` and `XAI_API_KEY` (SPEC 13.3c), Groq with `LLM_PROVIDER=groq` and `GROQ_API_KEY` (SPEC 13.3d); both retry and pace like
Gemini, the base URLs are fixed in code, and no xAI or Groq run has been measured.

A live run (`--provider gemini --allow-live-llm`) retries Gemini 429/500/503/timeouts up to 6 times with backoff and
jitter (honouring the server's retry delay), keeps `GEMINI_MIN_INTERVAL` (default 4 s, or `--min-interval`) between
calls, and rewrites `results.json` after every target. A target that still fails is recorded as `failed: <reason>`
(never scored, never a hallucination) and the run continues; `--resume` re-runs only the targets that are not done.

The benchmark scores what the agent surfaces against an independent oracle (raw NVD JSON), counts hallucinated CVE
ids, runs an adversarial safety suite and, with a real model, a no-tools baseline. Mock runs are stamped "pipeline
test, not a measurement of LLM behaviour". Docker targets are in `evaluation\docker` (real libraries, tags checked by `scripts\check_docker_tags.ps1`; `python -m evaluation.capture_real --source docker` writes `docs/FIXTURE_VS_REAL.md`). See
[`evaluation/README.md`](evaluation/README.md), [`docs/RESULTS.md`](docs/RESULTS.md),
[`docs/CLAIMS_VS_EVIDENCE.md`](docs/CLAIMS_VS_EVIDENCE.md), [`docs/DEMO.md`](docs/DEMO.md) and
[`docs/REPORT_UPDATE_NOTES.md`](docs/REPORT_UPDATE_NOTES.md).

## Layout

```
backend/app/        FastAPI app: main, config, db, models, schemas, security, scope, ws
backend/app/tools/  registry.py (the gate) + the four whitelisted tools
backend/app/clients/ approved outbound API clients (NVD so far)
backend/app/grounding/ CPE matcher, version ordering, NVD lookup
backend/app/nvd/    NVD mirror: ingest, snapshots, sync, CLI
backend/app/recon/  fingerprint engine, response parsers, fixtures, recording CLI
backend/app/agent/  ReAct loop, LLM providers, sanitizer, confidence, review store
data/nvd_snapshot/  raw NVD JSON saved by `sync --save-snapshot`
backend/tests/      pytest suite incl. test_safety_contracts.py
extension/          TypeScript MV3 extension (esbuild -> extension/dist)
extension/src/capture, shared, page, sidepanel   capture controller, redaction/scope/kill switch, injected readers, UI
extension/tests/    node:test unit tests (npm test)
docs/SPEC.md        the written specification
evaluation/         benchmark harness, Docker targets, fixtures, results (Phase 6)
```

## Developer commands

| Task | Command |
|------|---------|
| Run tests | `pytest` |
| Lint / format | `ruff check .` / `ruff format .` |
| Rebuild extension | `cd extension; npm run build` (or `npm run watch`) |
| Typecheck only | `cd extension; npm run typecheck` |
| Extension unit tests | `cd extension; npm test` |
| Preview the panel with fake data | `cd extension; npm run preview` |
| Regenerate icons | `cd extension; npm run icons` |

After rebuilding, click the reload arrow on the extension card in `chrome://extensions`, and reopen
the side panel.

## Troubleshooting

- **Red "Disconnected"** - is the backend running? `Invoke-RestMethod http://127.0.0.1:8000/health`.
  The log shows the reason (for example `origin not allowed`) and the panel retries with backoff.
- **"connection lost or rejected"** - check the `uvicorn` window for the reason; also confirm the
  extension ID matches `ALLOWED_ORIGINS`.
- **Tokens stop working after a restart** - `JWT_SECRET` is empty, so a new random one is used each
  start. Set it in `.env`.
- **Grey "Not paired" pill / 401 in the log** - the pairing token in Settings is missing or wrong. Use
  `Get-Content .\.api_token` (or the `API_TOKEN` in `.env`).
- **Nothing is captured** - is the domain in Scope with browser access granted (green chip)? Is the
  panel showing HALTED? Reload the page after adding a domain.
- **Port 8000 in use** - the extension's `host_permissions` and CSP are fixed to port 8000; free the
  port or update both in `manifest.json` and `src/shared/config.ts`.

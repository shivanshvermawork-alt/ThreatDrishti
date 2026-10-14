# ThreatDrishtiAI

A Chrome (Manifest V3) side-panel extension plus a FastAPI backend for **passive, read-only,
human-approved** web threat reconnaissance. The extension captures signals from pages you already
browse (headers, scripts, DOM markers) and streams them to the backend. A tool-restricted agent
fingerprints the stack and matches versions against a local NIST NVD database; every finding is a
review card that a human approves or rejects.

Safety is enforced in code, not prompts: the agent has exactly four read-only tools, targets are
checked against a server-side scope, and a CVE can only be shown if a deterministic version-range
match found it. Full design: [`docs/SPEC.md`](docs/SPEC.md).

**Status: Phase 3 done.** Spec, backend skeleton, local NVD mirror with a rule-based CPE version
matcher, the real `nvd_cve_search` tool and the three passive recon tools (fingerprint, crt.sh,
exposure, each with an offline fixture mode) are working. Each phase has its own section below.

| Phase | Scope |
|-------|-------|
| 0 | Structure and written spec - done |
| 1 | Working skeleton - done |
| 2 | NVD sync + CVE matcher + `nvd_cve_search` - done |
| 3 | Recon tools (fingerprint, crt.sh, exposure), egress guard, fixtures - done |
| 4 | ReAct agent with the LLM (mock or Gemini), gate, review cards |
| 5 | Staging benchmark, evaluation, REST authentication, extension integration |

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
8. Click the ThreatDrishtiAI toolbar icon (pin it from the puzzle-piece menu if you cannot see it).
   The side panel opens, and within a second the status pill should turn **green: Connected**. The
   log shows the `hello`, `hello_ack` messages and the four whitelisted tools appear in the Session
   card.

Bind address: keep the backend on `127.0.0.1`. `POST /api/session` has no user authentication in
Phase 1 (see SPEC section 9.3).

### Extension ID

`extension/manifest.json` contains a public `key`, which pins the extension ID to
`jobgkjliebahfknejfcfapcgimfhcpdp`. `.env.example` already lists that origin in `ALLOWED_ORIGINS`,
so no copy-paste of the ID is needed. If chrome://extensions shows a different ID, put
`chrome-extension://<that id>` in `ALLOWED_ORIGINS`.

## Trying the scope check by hand

The `default` project starts with an **empty scope, so all telemetry is rejected**. To see an
accepted telemetry message, put a domain you own or a lab host in scope:

```powershell
Invoke-RestMethod -Method Put -Uri http://127.0.0.1:8000/api/projects/default/scope `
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

## Layout

```
backend/app/        FastAPI app: main, config, db, models, schemas, security, scope, ws
backend/app/tools/  registry.py (the gate) + the four whitelisted tools
backend/app/clients/ approved outbound API clients (NVD so far)
backend/app/grounding/ CPE matcher, version ordering, NVD lookup
backend/app/nvd/    NVD mirror: ingest, snapshots, sync, CLI
data/nvd_snapshot/  raw NVD JSON saved by `sync --save-snapshot`
backend/tests/      pytest suite incl. test_safety_contracts.py
extension/          TypeScript MV3 extension (esbuild -> extension/dist)
docs/SPEC.md        the written specification
evaluation/         benchmark placeholder (Phase 5)
```

## Developer commands

| Task | Command |
|------|---------|
| Run tests | `pytest` |
| Lint / format | `ruff check .` / `ruff format .` |
| Rebuild extension | `cd extension; npm run build` (or `npm run watch`) |
| Typecheck only | `cd extension; npm run typecheck` |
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
- **Port 8000 in use** - the extension's `host_permissions` and CSP are fixed to port 8000; free the
  port or update both in `manifest.json` and `src/shared/config.ts`.

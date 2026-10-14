# ThreatDrishtiAI

A Chrome (Manifest V3) side-panel extension plus a FastAPI backend for **passive, read-only,
human-approved** web threat reconnaissance. The extension captures signals from pages you already
browse (headers, scripts, DOM markers) and streams them to the backend. A tool-restricted agent
fingerprints the stack and matches versions against a local NIST NVD database; every finding is a
review card that a human approves or rejects.

Safety is enforced in code, not prompts: the agent has exactly four read-only tools, targets are
checked against a server-side scope, and a CVE can only be shown if a deterministic version-range
match found it. Full design: [`docs/SPEC.md`](docs/SPEC.md).

**Status: Phase 0 + Phase 1 (skeleton).** Spec, backend (auth, WebSocket, DB, scope, sanitizer,
tool registry with stubs, safety tests) and the side-panel shell are working. No agent, NVD matcher
or recon tools yet.

| Phase | Scope |
|-------|-------|
| 0 | Structure and written spec - done |
| 1 | Working skeleton - done |
| 2 | NVD sync + CVE matcher, real tools (fingerprint, crt.sh, Shodan/Censys), confidence calculator |
| 3 | ReAct agent loop with the LLM (Gemini or mock) |
| 4 | Full extension: passive capture, scope handling, review cards |
| 5 | Staging benchmark and evaluation |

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

## Layout

```
backend/app/        FastAPI app: main, config, db, models, schemas, security, scope, ws
backend/app/tools/  registry.py (the gate) + four stub tools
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

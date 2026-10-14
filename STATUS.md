# STATUS - end of the unattended run (Phases 5, 6 and 7)

Written 2026-10-14. Three new commits on `main`, nothing pushed, git config untouched:

```
80f91d3 Phase 7: report assets, claims table, demo script, verify_all
ecff9bd Phase 6: benchmark runner, ground truth, docker targets
c861443 Phase 5: extension capture, scope, kill switch, review UI, REST auth, export
```

I never read `.env` or `.api_token`, never asked for a key and never called Gemini. Numbers below that come from the
benchmark are copied from `evaluation/results/fixture-mock/results.json`; everything else lives in `docs/RESULTS.md`.

## 1. Done, per phase

- **Phase 5** - bearer-token auth on every REST route except `/health` (a test scans the routes); CORS for the extension
  only; `halt` message; `agent_status` / `round_summary` messages; review cards with matched rule and NVD timestamp;
  `/findings` and `/export` (approved only, JSON and Markdown); extension with observe-only capture, in-browser redaction,
  scope screen with per-domain permissions, persistent kill switch, new side panel (live stream, confidence meter,
  grouped cards with top 5 by CVSS, export, light/dark), unit tests and manifest tests.
- **Phase 6** - `evaluation/`: independent oracle from the raw NVD JSON, metrics, runner, loopback-only telemetry
  stand-in, Docker compose targets T1-T5 (written, **not run**), no-gate baseline mode (fake-client tested; "not measured"
  for the mock), adversarial safety suite (8 cases), generated `docs/RESULTS.md` and generated blocks in SPEC section 7 and
  `evaluation/README.md`. Mock runs are stamped "pipeline test, not a measurement of LLM behaviour". A real run is
  committed in `evaluation/results/fixture-mock/` (headline: micro precision 0.994, recall 1.000, 0 hallucinated ids shown,
  8 of 8 adversarial cases handled safely, two identical repeated runs; one surfaced CVE is "unverifiable" - details in RESULTS.md).
- **Phase 7** - `python -m evaluation.report` (four PNG figures, tables as Markdown and CSV, placeholders, claims table),
  `docs/CLAIMS_VS_EVIDENCE.md`, `docs/DEMO.md`, `docs/REPORT_UPDATE_NOTES.md`, README (Mermaid architecture, quickstart,
  safety model with the proving tests, limitations), `scripts\demo_prep.ps1`, `scripts\demo_target.py`,
  `scripts\verify_all.ps1`, SPEC sections 7, 11 and 12.

## 2. Test results (last full run, via `scripts\verify_all.ps1`: TOTAL PASS, 8 of 8 steps)

| Check | Result |
|-------|--------|
| pytest | 1194 passed, 3 skipped |
| ruff check / ruff format --check | clean / 115 files formatted |
| extension build and typecheck | OK |
| extension tests (`npm test`) | 105 passed |
| mock benchmark run + report generator | OK (written to a temp folder) |

Skipped tests: 2 in `golden/` (the integer oracle only handles purely numeric versions, so the OpenSSL `1.0.1f` case is
skipped on purpose); 1 Docker test (`test_the_containers_answer_on_loopback`): Docker Desktop cannot start here, the test
says so and runs automatically once Docker is up.

## 3. Decisions I made (also in `docs/SPEC.md`)

- Your Phase 6 message was cut off after "exact image tags from the SPEC.md table. If"; I took the rest from SPEC section 7.
- REST auth: one static **pairing token** (`API_TOKEN`, else a random one kept in `.api_token`) mints sessions; session JWTs
  work on their own project only; docs endpoints are off; CORS is the extension origin only.
- Extension manages domains only; it preserves the backend's CIDRs; the backend's scope list wins on connect.
- Allow-listed response headers only (`extension/src/shared/header-allowlist.json`); `ver`/`v`/`version` query values that look
  like versions are the only query text kept.
- T4/T5 nginx is `nginx:1.28.0` with `server_tokens off` (no CVE for >= 1.27.4 in the 2026-10-14 snapshot).
- Ground truth is derived by an oracle from raw NVD JSON, not typed. Strict precision: CVEs the oracle cannot judge count as
  not confirmed (shown separately as "unverifiable"). NVD-cited ids on a card are not hallucinations.
- CVE ids other than a finding's own are replaced by a placeholder in exported text.
- Lint: `E501` is not enforced under `evaluation/` or in `test_benchmark.py` (long report prose and data tables); every other rule is.
- "Composite score", "CCA" and "SC" are undefined in the repo: composite stays NOT MEASURED YET, CCA is shown as strict
  precision (NOT SUPPORTED at 100%), SC as the adversarial share. "No other system does this" and competitor figures:
  NOT SUPPORTED, "needs a citation or removal".
- Installed `matplotlib` and `@types/node` (pinned in `requirements.txt` / `package.json`); `pyyaml` pinned too.
- `.env.example` includes your own `GEMINI_MODEL` edit (it was uncommitted; it went into the Phase 5 commit).

## 4. Not verified

- **Real Chrome**: the extension was never loaded in Chrome. The panel was viewed in the in-app browser with a fake `chrome`
  API (`npm run preview`); the service worker, `chrome.webRequest`, `chrome.scripting` and permission prompts are untested.
- **Docker**: never started. Image tags `httpd:2.4.49`, `nginx:1.20.0`, `tomcat:9.0.30`, `nginx:1.28.0` are all marked
  UNVERIFIED in `evaluation/docker/README.md` (the Tomcat tag may need a JDK suffix). Docker mode and its results are untested.
- **Real NVD**: the snapshot was synced on 2026-10-14; nobody compared a sample with nvd.nist.gov. The oracle shares that data.
- **Gemini / any live model**: never called. The no-gate baseline, live latency and live-model hallucination are NOT MEASURED.
- **Human agreement** (approve/reject) is not measured; fixtures are synthetic; the PowerShell scripts were syntax-checked and
  `verify_all.ps1` was run, but `demo_prep.ps1` was not executed (it starts servers and windows).
- A dev server (`extension\dev\preview-server.mjs`) may still be running in the background; close it if so.

## 5. Commands to run next (PowerShell, repository root, in order)

```powershell
cd C:\Users\shiva\OneDrive\Desktop\ThreatDrishtiAI
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
powershell -ExecutionPolicy Bypass -File .\scripts\verify_all.ps1
```

```powershell
# NVD data present? (otherwise: ..\.venv\Scripts\python.exe -m app.nvd load-snapshot)
cd backend; ..\.venv\Scripts\python.exe -m app.nvd status; cd ..
cd extension; npm run build; cd ..
powershell -ExecutionPolicy Bypass -File .\scripts\demo_prep.ps1      # prints the pairing token and next steps
```

```powershell
# optional, when Docker Desktop works: verify the tags, then run the real containers
docker manifest inspect httpd:2.4.49
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --source docker
# optional, YOU run it (calls the live API): the no-gate baseline with a real model
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --provider gemini --allow-live-llm
.\.venv\Scripts\python.exe evaluation\run_benchmark.py docs
.\.venv\Scripts\python.exe -m evaluation.report evaluation\results\fixture-mock
```

## 6. Manual Chrome test checklist

1. `chrome://extensions` -> Developer mode -> Load unpacked -> `extension\dist`; pin the icon; open the panel.
2. Settings: paste the pairing token; Save and reconnect -> pill turns green "Connected"; four tools listed.
3. Scope: add `localhost` -> Chrome asks for access to that site only -> chip "synced with backend". Try `*.com`, `*`, `10.0.0.0/8`: refused.
4. Open `http://localhost:8081/` (demo target). Live tab: "Page captured", thoughts, tool calls, confidence meter, rounds x/5.
5. Review tab: cards grouped by severity, top 5 per group, "Show N more"; open one card (rule, bounds, NVD date).
6. Approve one card and reject another; the cards change status.
7. Export approved -> Markdown and JSON; open them: only the approved finding, disclaimer present.
8. Press KILL SWITCH: banner HALTED, pill HALTED. Reload the extension (chrome://extensions): still halted. Open another in-scope page: nothing captured. Re-arm: works again.
9. Check in DevTools (service worker) that only `main_frame` headers and `script` requests are listened to, and that no request is blocked or changed.
10. Look for cookie values in the backend's audit log (`telemetry_received` rows): there must be names only.

## 7. Known issues

- Distribution-specific CVEs can surface as **conditional matches** (e.g. a SUSE-packaging CVE for Tomcat); they are flagged on the card but still shown. One case is counted as an unverifiable false positive in the results.
- Some matches the oracle cannot judge (non-numeric versions) are not in the ground truth, so recall is only verified for numeric rules.
- Telemetry is captured for full main-frame loads only (no SPA route changes, iframes, XHR).
- While halted, review decisions are disabled (they travel over the WebSocket); export still works.
- Round latency in the figures excludes the closing gate/explain step; timings are not deterministic.
- Windows prints LF/CRLF warnings (no `.gitattributes`); harmless.
- The `golden` tests need the NVD snapshot in `data\nvd_snapshot\` (git-ignored) or they skip.

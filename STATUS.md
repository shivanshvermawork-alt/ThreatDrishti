# STATUS - end of the unattended run (Phases 2, 3 and 4)

Written 2026-10-14. Three phase commits on `main` (plus one that adds this file), nothing pushed:

```
1ad0c5a Phase 4: ReAct agent, CVE gate, review cards
991c5dd Phase 3: passive recon tools, egress guard, fixtures
f5f9fe5 Phase 2: local NVD mirror, CPE version matcher, nvd_cve_search
```

Phase 5 was not started. I never read `.env`, never asked for a key, never called the Gemini API.

## 1. Done

- **Phase 2 (NVD + matcher).** Local NVD mirror (`cve`, `cpe_match`, `nvd_sync_state`, FTS5 index), NVD
  API 2.0 client, `python -m app.nvd sync | load-snapshot | status | lookup`. Pure CPE matcher with a
  documented version ordering (2.4.49, 1.0.1f, 1.0.1zh, 2.17.0-rc1, 10.0.0-M1...), ranges,
  exact/wildcard rules, OR/AND/"running on"/negate configurations, `needs_version`, verdicts that name
  the rule and bound that fired. Real `nvd_cve_search` tool. Golden tests against the real snapshot.
- **Phase 3 (recon tools).** Egress guard (`clients/egress.py`, 5-host allowlist, https only, no
  redirects), `RECON_MODE=fixture|live`, `fingerprint_technologies` (own 30-technology rule file, no
  version unless in the evidence), `crt_sh_lookup` (scope-tagged names, wildcards apart),
  `exposure_lookup` (InternetDB default, Shodan/Censys optional, no DNS, hints never verdicts), five
  synthetic fixture targets T1-T5, `python -m app.recon list | fingerprint | record`. Tests block all
  non-loopback sockets by default.
- **Phase 4 (agent).** Bounded ReAct loop (5 rounds, 4 calls/round, 20/session), mock and Gemini
  providers, sanitizer with injection flagging, computed confidence, the CVE gate with
  `rejected_candidate` audit rows, findings + `review_card` streaming over the WebSocket,
  `review_decision` handling, `python -m app.agent.run`, `scripts\smoke_gemini.ps1`.
- **Docs.** `docs/SPEC.md` (v0.3) and `README.md` updated for every phase (new sections 5.7-5.9, 8.1, 10).

## 2. Test results

| Run | pytest | ruff |
|-----|--------|------|
| With the NVD snapshot in `data\nvd_snapshot\` (now) | **1045 passed, 2 skipped** in ~66 s | `ruff check`: All checks passed; `ruff format --check`: 84 files already formatted |
| With the snapshot folder emptied (checked by hand) | 919 passed, **128 skipped**, 0 failed | same |

- The 2 skips (snapshot present): the independent-integer-oracle golden test only handles purely
  numeric versions, so it skips the OpenSSL `1.0.1f` case, with that reason printed.
- The 128 skips (snapshot absent): all golden tests (120), the chain test on real data (1) and the
  real-data agent tests (7). Each prints `no NVD snapshot in data/nvd_snapshot/ - run: ...`. None pass
  silently and none fail.
- The golden candidate IDs (`backend\tests\golden\expected_cves.json`, marked "TO BE VERIFIED") all
  matched the data, so none showed up as xfail. The results table is regenerated into
  `backend\tests\golden\golden_report.md` (git-ignored) on each run.

## 3. Decisions I made on your behalf

All are also written into `docs/SPEC.md`.

**Data and numbering**
- I ran `python -m app.nvd sync --save-snapshot` once (it worked: 12 products, ~24 MB of JSON in
  `data\nvd_snapshot\`, git-ignored). `twitter:bootstrap` returned 0 CVEs, as expected.
- Because real data was present, I filled the SPEC benchmark table from the matcher's output instead of
  leaving TBD (T1 88 CVEs incl. CVE-2021-41773 **and** CVE-2021-42013 via exact 2.4.49 entries; T2 via
  `f5:nginx`, 6 CVEs incl. CVE-2021-23017; T3 77 incl. CVE-2020-1938; T4 jQuery 2 + Bootstrap 6; T5
  jQuery 3.7.1 none). Each row is labelled "confirmed by data, spot check pending". nginx versions for
  T4/T5 stay TBD.
- The README roadmap numbering now matches your prompts: 3 = recon tools, 4 = agent, 5 = benchmark +
  REST auth + extension integration.

**Matcher**
- Version ordering: numeric release segments; qualifiers `dev < alpha < beta < milestone(M)/pre < rc
  < final/none < sp/patch`; a glued letter is a post-release patch letter (`1.0.1 < 1.0.1f < 1.0.2`,
  OpenSSL `z < za < zh`); unparseable (`2.4.x`, `latest`, Unicode digits) is `uncomparable` and never
  matches. Unknown version tokens (`""`, `unknown`, `*`, `-`...) give `needs_version`.
- "Running on" platform nodes cannot be observed, so a CVE reachable only through them is a
  **conditional match** (`match` with `unverified_conditions` listed); a CVE whose product rule fails is
  never rescued by a platform node.
- CPE attributes other than vendor/product/version/update are ignored (e.g. `nginx plus` vs open
  source). Rejected CVEs are excluded.
- nginx maps to both `f5:nginx` (41 CVEs, real data) and `nginx:nginx` (2); Bootstrap to
  `getbootstrap` and `twitter`.

**Phase 3**
- Egress allowlist is exactly the five hosts you listed. The LLM is the one other outbound path: the
  `google-genai` SDK owns its transport, so Gemini's host is not in the allowlist; the SDK may be
  imported only in `agent/llm/gemini.py` (a test pins that). Documented in SPEC 8.1.
- Fixtures are hand-built and labelled `synthetic`. Exposure fixtures are in Shodan InternetDB format
  for private IPs (10.20.0.x); live mode refuses private addresses on purpose, and `app.recon record`
  is the way to capture real data for a public host.
- Telemetry schema gained optional `cookie_names` (names only) and `remote_ip`.
- Fingerprint confidence = noisy-OR of distinct evidence weights (cap 0.99); a version needs 3 parts
  (2 for IIS) or it is ignored; equal-strength conflicting versions give no version.
- Tool outputs now carry `source`, `mode`, `fetched_at`; `nvd_cve_search`'s `queried_at` became
  `fetched_at`; `crt_sh_lookup` returns `names[{name,in_scope}]` plus `subdomains` (in-scope only).

**Phase 4**
- **Confidence weights**: product_identified 0.15, version_observed 0.25, cpe_range_match 0.40,
  exposure_confirmed 0.15, second_source 0.05 (sum 1.00; identified + versioned + range-matched = 0.80
  = the stop threshold). This replaced the 0.20/0.25/0.35/0.20 table from Phase 0.
- **Stopping**: a technology with CPE candidates is a hypothesis, resolved when its observed versions
  were asked of NVD (or, with no version, when exposure was tried or impossible). The loop stops when
  none is open. The model's `done` only ends the run if it has nothing left to request.
- A closing **explain** call (not a round, no tools) writes explanation text; templates are used if it
  fails.
- **Argument policy**: `fingerprint_technologies` always runs on the real telemetry; `nvd_cve_search`
  only accepts code-derived `(vendor, product, version)` tuples. This goes beyond your spec on purpose:
  otherwise a model could fabricate "observed" evidence.
- The audit action for dropped CVE ids is `rejected_candidate` (replacing the SPEC's old
  `hallucinated_cve_dropped`), with `origin` = `llm_text | telemetry | provider_hint | nvd_tool`.
- New WebSocket error codes `unknown_finding` and `already_reviewed`; a decision is final once made;
  the reply to a decision is the updated `review_card`.
- `AGENT_ENABLED` defaults to true (tests turn it off). New settings: `RECON_FIXTURE_TARGET`,
  `GEMINI_TIMEOUT_SECONDS`, `GEMINI_MAX_RETRIES`, `SHODAN_API_KEY`, `CENSYS_API_ID/SECRET`.
- Gemini is asked for JSON via `response_mime_type` without a response schema (Gemini's schema dialect
  cannot express free-form tool arguments); our parser validates and the loop retries once.
- I changed existing tests where the contract moved on purpose: the safety test that said "no HTTP
  client exists" (now: exactly five approved client modules, only egress builds a client), the
  stub-returns-not_implemented registry tests, and the WS test for `review_decision`.

**Housekeeping**
- `google-genai==2.30.1` is pinned in `requirements.txt`. I installed it into `.venv` to read its real
  API; that moved `websockets` to 16.1.1. Nothing else changed in the venv.
- My manual `app.agent.run` runs wrote 96 pending `bench-*` findings into your `threat_drishti.db`; I
  deleted those rows. The `bench-t1/t4/t5` projects and their (append-only) audit rows remain.

## 4. Not verified

- **Real Gemini.** The provider is only tested against a fake client. Response shape, JSON-mode
  behaviour, quota/timeout handling and token-usage fields against the live service are unconfirmed.
  Run `scripts\smoke_gemini.ps1`.
- **Real Chrome / the extension.** No extension code was touched. It does not send `cookie_names` or
  `remote_ip`, does not know the new message types, and does not render review cards. The WebSocket
  agent path is tested with Starlette's test client only.
- **Live crt.sh, Shodan InternetDB, Shodan, Censys.** All tested with mock transports. Real response
  quirks (crt.sh timeouts, InternetDB rate limits, Censys auth) are unverified.
- **NVD data against the NVD website.** The matcher agrees with an independent integer oracle on the
  loaded snapshot and with every candidate ID, but nobody has compared individual CVEs with
  nvd.nist.gov by hand. NVD data changes over time (this snapshot is from 2026-10-14).
- **Version-less and odd real-world versions.** About 400 version strings in the snapshot cannot be
  ordered (WordPress codenames, Cisco IOS trains...); they are skipped as `uncomparable`. Not an issue
  for the benchmark products, but not audited per product.
- **Conditional-match semantics** (platform nodes) are my interpretation; check a couple of Windows-only
  CVEs (e.g. in `lookup apache http_server 2.4.49`) and decide if you want them surfaced.

## 5. Exact commands to run next (PowerShell, repo root)

```powershell
cd C:\Users\shiva\OneDrive\Desktop\ThreatDrishtiAI
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\python.exe -m pip install -r requirements.txt   # picks up google-genai; safe to repeat
```

```powershell
# 1. (Optional) refresh the local NVD data and the snapshot. Already done once; needs NVD_API_KEY in .env.
cd backend
..\.venv\Scripts\python.exe -m app.nvd sync --save-snapshot
..\.venv\Scripts\python.exe -m app.nvd status
..\.venv\Scripts\python.exe -m app.nvd lookup apache http_server 2.4.49 --max-results 100
```

```powershell
# 2. (Optional) rebuild a database from the saved snapshot with no network
..\.venv\Scripts\python.exe -m app.nvd --db sqlite:///./scratch.db load-snapshot
```

```powershell
# 3. Tests and lint (about a minute with the snapshot; golden results land in tests\golden\golden_report.md)
cd ..
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check .
```

```powershell
# 4. The mock agent on the benchmark targets (no key, no network; writes pending findings to the DB)
cd backend
..\.venv\Scripts\python.exe -m app.recon list
..\.venv\Scripts\python.exe -m app.agent.run --target T1 --provider mock --verbose
..\.venv\Scripts\python.exe -m app.agent.run --target T4 --provider mock
..\.venv\Scripts\python.exe -m app.agent.run --target T5 --provider mock
```

```powershell
# 5. The ONE real Gemini run (needs GEMINI_API_KEY in .env; sends sanitised fixture telemetry to Google)
cd ..
powershell -ExecutionPolicy Bypass -File .\scripts\smoke_gemini.ps1 -Target T1
```

```powershell
# 6. (Optional, LIVE) record real crt.sh / InternetDB data for a PUBLIC host you own. It only asks
#    crt.sh and the index, never the host; old fixture files are kept as *.bak.
cd backend
..\.venv\Scripts\python.exe -m app.recon record T1 --domain your-host.example.com --ip 203.0.113.10
```

To see the WebSocket agent against fixtures, set `RECON_FIXTURE_TARGET=T1` in `.env`, start the
backend, and give a project the scope in `evaluation\fixtures\T1\meta.json`.

## 6. Known issues and deferred items

- **REST endpoints still have no authentication** (`POST /api/session`, project and scope endpoints).
  Bind to 127.0.0.1 only. Planned for Phase 5.
- **Extension integration** (send `cookie_names` and `remote_ip`, render the agent stream and review
  cards, send `review_decision`) is not done; the backend side is ready and tested.
- **One agent run per WebSocket session at a time**; telemetry arriving during a run is logged and
  skipped. No cross-page aggregation; each run creates its own findings (repeat visits make duplicates).
- **Volume.** T1 yields 88 review cards. Fine for a benchmark, heavy for a human; grouping or a
  per-technology cap is a product decision.
- **The FTS5 explanation index (Phase 2) exists but the agent does not use it yet**; the explain step
  uses the model's own text and templates.
- **Platform conditions and other CPE attributes** are not matched (see section 3).
- The golden suite takes ~40 s (one real database load is cached in `backend\tests\.snapshot_cache`,
  git-ignored). The snapshot files (~24 MB) are git-ignored; commit them only if you want offline CI.
- **Phase 5 scope** (not started): benchmark runner and metrics, REST auth, extension work, pinning the
  nginx image tag for T4/T5, hand-verifying the benchmark ground truth against NVD.
- Git prints LF/CRLF warnings on Windows; there is no `.gitattributes`. Harmless, but you may want one.

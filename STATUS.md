# STATUS - LLM providers (xAI, Groq) added; earlier: Docker Gemini run, live comparison, real-site run

## Latest: LLM providers (xAI and Groq)

Commits (local, nothing pushed, git config untouched): `eebdbd7` Add a Groq LLM provider; share one OpenAI-compatible implementation with xAI
(this task), `1705e91` Add an xAI (Grok) LLM provider next to Gemini (previous task). No real API was called and `.env`/`.api_token` were not read;
no existing results or benchmark numbers were touched; `smoke_xai.ps1` and `smoke_groq.ps1` were written, not run.

- **One implementation, three thin names.** `backend/app/agent/llm/openai_compat.py` (`OpenAICompatibleProvider`) is the xAI provider generalised:
  timeouts; retry of 408/429/500/502/503/504, timeouts and connection errors with exponential backoff and jitter; `Retry-After` / `retry-after-ms`
  honoured (up to 300 s), and when there is no header a "try again in 7.66s" hint from a rate-limit message (best effort, only the number is read);
  auth/bad-request errors never retried; a minimum interval shared by the instances of a vendor; token usage returned; the key never logged or in an
  error. `xai.py` and `groq.py` only name the vendor (fixed base URL, key setting, own pacer). The base URL is a class attribute, passed to the SDK
  explicitly: no constructor argument and no environment variable (`OPENAI_BASE_URL`, `GROQ_BASE_URL`) can change it (tested).
- **Groq** (docs checked 2026-10-19): base URL `https://api.groq.com/openai/v1`; JSON object mode is documented as supported by all models and needs
  the prompt to ask for JSON (it does); strict `json_schema` is only for a few models and is not used; no native tools or streaming are sent, so a
  model's tool-use support does not matter; `logprobs`/`logit_bias`/`top_logprobs`/`messages[].name` (rejected by Groq) are never sent; a 429 carries
  `retry-after` in seconds. Default model `llama-3.3-70b-versatile`, `GROQ_MIN_INTERVAL` 2 s, `GROQ_TIMEOUT_SECONDS` 60 s, `GROQ_MAX_RETRIES` 6.
- **Config.** `llm_provider` is `Literal["mock","gemini","xai","groq"]`; `GROQ_API_KEY` (SecretStr), `GROQ_MODEL`, `GROQ_TIMEOUT_SECONDS`,
  `GROQ_MAX_RETRIES`, `GROQ_MIN_INTERVAL`; `LLM_PROVIDER=groq` without a key fails at start-up. Factory, `app.agent.run`, `run_benchmark.py`,
  `run_real_sites.py` (`--provider groq`, live runs still need `--allow-live-llm`) and the model name in the results metadata know Groq.
- **Safety contract.** `LLM_SDK_MODULES` pins the `openai` SDK to `openai_compat.py` only (and `google` to `gemini.py`); `xai.py` and `groq.py` are tested
  to import neither the SDK nor an HTTP library; the HTTP-library rule also covers `httpx2`/`httpcore`/`httpcore2`. No rule was weakened.
- **Tests (fake client, no network):** `test_groq.py` (success, malformed JSON, 429 with `Retry-After` and message waits, auth/bad request not retried,
  key never in logs or errors, base URL fixed, config, factory, results metadata), plus the adjusted `test_xai.py` and safety tests.
- **Test results:** `scriptserify_all.ps1` TOTAL PASS, 8 of 8 steps; **pytest 1658 passed, 2 skipped**; extension tests 158 passed.
- **Not verified / not done:** no live call to xAI or Groq (model ids, JSON mode on a given model and the real 429 message format are from the
  vendors' docs and my reading of them, not from a run); which model works best is not measured; nothing was benchmarked with either provider.
  The "try again in" message parsing is a best-effort fallback that Groq's docs do not promise.
- **Next (manual):** put `GROQ_API_KEY` (or `XAI_API_KEY`) in `.env` yourself, then
  `powershell -ExecutionPolicy Bypass -File .\scripts\smoke_groq.ps1 -Target T1` (or `smoke_xai.ps1`); both make live calls.

---


Written 2026-10-16. Local commits on `main` (nothing pushed, git config untouched, author unchanged). No live model was called in the last two tasks
(no `--provider gemini`, no `--allow-live-llm`); `.env` and `.api_token` were not read.

```
18b57d5   docs: declare the Docker Gemini comparison and update RESULTS.md and DEMO.md   (latest task, commit 2)
83d24c2   results: add the Docker run with Gemini (3 runs, 5 targets)                      (latest task, commit 1)
1c5da3c   docs: update RESULTS.md and DEMO.md with measured numbers                           (commit 3)
a232d40   results: add the real-sites run (3 self-hosted apps)                                 (commit 2)
5959d38   compare: comparison-latest.json records and follows its declared source; test follows the source   (commit 1)
9e69790   Commit live Gemini comparison results                                               (earlier)
```

## 1. What changed

**Commit 1 - `comparison-latest.json` follows its declared source**
- The file is now built from ONE named results file and carries a `source` block: `results_file`, `provider` (`gemini` / `mock`), `model`,
  `repeat`, `label` (`PIPELINE TEST` for mock, `LIVE GEMINI RUN: MEASURED` for gemini). The model is read from the results file; the existing
  live run (`fixture-gemini`) predates the field, so it says `"not recorded"`; from now on `run.model` and `comparison.model` are written.
- It was regenerated from `evaluation/results/fixture-gemini/results.json` with the new `python evaluation\run_benchmark.py latest
  --from-results <results.json>` (reads a file, calls no model). `fixture-gemini/` was not touched (`git` shows no change there).
- `test_compare.py`: the committed file must equal the comparison of the results file it declares (live or mock) and its `source` block must
  agree with that file; it no longer fails because the file is the live version. A new test covers the mismatch cases (changed number, wrong
  provider, wrong label, no source, missing file). Stamping tests: a mock source stays "PIPELINE TEST / pipeline test, not a measurement of
  LLM behaviour" with the unguarded arm "not measured"; a live source is "measured" and names provider and model.
- The panel card (`GET /api/comparison`, `grounding.ts`) shows provider and model, or "model not recorded"; the report generator and the claims
  table read the declared source. A normal `--compare` mock run no longer overwrites a measured file (it says so), and runs written outside
  `evaluation/results/` never become the latest.

**Commit 2 - the real-site run**
- `evaluation/results/real-sites/20261016T063258Z/` (results.md, results.json, telemetry/) is committed unchanged. I searched the folder for an
  e-mail address and for the word "contact": none, so nothing was redacted. Also regenerated: claim C33 and `table_real_sites.*`.

**Commit 3 - docs**
- `docs/RESULTS.md` is generated, so the generator (`evaluation/benchmark/report.py`, `docs_extras`) was changed: it now writes a
  "Latest declared comparison" section (the live Gemini numbers) and a "Real sites (self-hosted, 3 apps)" section with the numbers copied
  from `results.json` (3 of 3 scored, 6 components: 4 correct, 0 wrong, 1 not observed, 1 missed) and the curated notes stored next to the run
  (`evaluation/results/real-sites/20261016T063258Z/NOTES.md`: mock provider; collector skipped by robots.txt so telemetry came from the
  extension; DVWA PHP missed, no `X-Powered-By`; phpMyAdmin `?v=5.2.3` treated as a cache-buster, no rule tuned afterwards; oracle consistency,
  not truth; Debian back-port caveat; small sample). The sections survive `run_benchmark.py docs`, and a test keeps RESULTS.md in sync.
- `docs/DEMO.md`: the lines that said "not measured / not run / has not been done" and now have a results file were replaced by the numbers and
  the file they come from (live Gemini comparison, Docker mock run, T6: 83 candidates, all "possible back-port false positives, unverified", real
  sites). A test checks that the quoted numbers equal the results files. Left as "not measured": the Docker run with a live model (see below).

## 2. Test results

`powershell -ExecutionPolicy Bypass -File .\scripts\verify_all.ps1` (the script lives in `scripts\`, not the repo root): **TOTAL PASS, 8 of 8 steps**.

| Check | Result |
|-------|--------|
| pytest | 1526 passed, 2 skipped |
| extension tests | 158 passed |
| ruff check / format, extension build / typecheck, mock benchmark run, report generator | PASS |

Nothing was skipped: the script runs without network or a model (the Docker test used the local Docker daemon).
`git status` shows no `real_sites.yaml`, no `real-telemetry`, no `.env`, no `.api_token` (they are git-ignored; `real-telemetry/` and
`real_sites.yaml` are in `.gitignore`).

## 3. Docker run with Gemini committed and declared (latest task)

Commits: `83d24c2` results: add the Docker run with Gemini (3 runs, 5 targets); `18b57d5` docs: declare the Docker Gemini comparison and update
RESULTS.md and DEMO.md. No live model was called; `fixture-gemini/` was not touched.

- `evaluation/results/docker-gemini/results.json` records: source docker, provider gemini, model `gemini-3.5-flash-lite`, `--compare`, 3 runs per
  target, all 5 targets completed, none failed, started 2026-10-15T18:42:45Z, finished 18:59:44Z. The `findings/` folder and `results.md` are
  present. Nothing was missing.
- `comparison-latest.json` now declares `docker-gemini/results.json` (`run_benchmark.py latest --from-results ...`); RESULTS.md, the claims table,
  the report tables and the comparison figure follow it; the older `fixture-gemini` comparison is still shown in RESULTS.md and quoted in DEMO.md.
- **Determinism finding ("DIFFERED for T2, T4").** From the file: in all 3 runs of T2 and T4 the grounded pipeline returned exactly the expected
  CVEs (T2: 6 returned = 6 applicable = 6 expected; T4: 8 = 8 = 8; nothing fabricated, nothing extra, recall 1.000 in every run), so the set of
  surfaced CVEs did not change. T1, T3 and T5 were identical in everything the check compares. **What else differed in T2 and T4 is not
  recorded:** the check compares stop reason, rounds, tool calls, per-round confidence and per-CVE fields, but the results file keeps those
  only for the first run, so I cannot say which one differed and I did not guess (re-running would need the live model). Only token counts are
  saved per run, and they are not part of the check: T2 input/output tokens were 4574/1171, 6191/1168, 6140/1182; T4 were 7868/1993,
  7772/2158, 7876/1589. A suggested follow-up (not done): save the names of the differing fields in `determinism` for future runs.
- `docs/RESULTS.md` has a generated section "Docker targets with a live model" with one plain sentence per target; `docs/DEMO.md` now quotes
  the Docker numbers from the file (unguarded arm: 25 CVEs on average, fabricated 0.132, inapplicable 0.203, applicable 0.665, recall 0.092;
  grounded: 179 CVEs, 0.000, 0.006, 0.994, 1.000).
- Deleted as you asked: `evaluation/results/comparison-latest.live-backup.json` and the real-sites folders `20261016T061359Z` and
  `20261016T062147Z` (both untracked, failed collector runs). Nothing else was deleted. The note next to the committed real-site run
  (`NOTES.md`) cited the second folder, so it now says that run was deleted.
- Test results: `scriptserify_all.ps1` TOTAL PASS, 8 of 8 steps (1531 pytest passed, 2 skipped; 158 extension tests passed). Skipped: nothing.
  `git status` shows no `.env`, `.api_token`, `real_sites.yaml` or `real-telemetry`.

## 4. Next manual steps (Command Prompt, repository root)

a. Docker benchmark with Gemini: done and committed (section 3). Only repeat it (it calls the live API) if you want to learn what differed in
   T2 and T4; use a new folder so the committed run is kept:
```
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --source docker --provider gemini --allow-live-llm --min-interval 15 --compare --repeat 3 --out evaluation\results\docker-gemini-2
```
b. Spot-check about 10 of the 83 T6 candidates (`evaluation\results\docker-t6\results.md`) on Ubuntu's security tracker
   (https://ubuntu.com/security/cves, package `apache2`, Ubuntu 22.04). Only that can turn "possible back-port false positive, unverified" into a
   true or false positive.
c. Test the new features in real Chrome (`cd extension`, `npm run build`, load `extension\dist`, then `powershell -ExecutionPolicy Bypass -File
   .\start.ps1`): pairing, wizard, Simple/Detailed view, the "Why grounding matters" card (it should now show provider gemini and model
   gemini-3.5-flash-lite), keyboard shortcuts, kill switch.

## 5. Known issues

- The older live comparison (`fixture-gemini`) has no model name (`not recorded`); `docker-gemini` and every later run record it.
- Determinism for T2 and T4 of `docker-gemini`: the CVE set was identical in all runs, but what else differed is not recorded (section 3).
- T3 surfaces one CVE more than the oracle (77 vs 76): its rule has a non-numeric bound the oracle cannot judge ("unverifiable"); see
  `docs/RESULTS.md`.
- Real-site precision/recall of 1.0 is against an oracle built from the same NVD data; it shows consistency, not that the CVEs apply. DVWA
  and phpMyAdmin run Debian packages, so their Apache/PHP CVEs are possible back-port false positives, unverified.
- Windows prints LF/CRLF warnings on `git add`; they are harmless.

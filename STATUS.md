# STATUS - live comparison made reproducible, real-site run recorded, docs updated

Written 2026-10-16. Local commits on `main` (nothing pushed, git config untouched, author unchanged). No live model was called in this task
(no `--provider gemini`, no `--allow-live-llm`); `.env` and `.api_token` were not read.

```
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

## 3. Things I did not do, and why

- **`evaluation/results/docker-gemini/` is untracked and I did not commit or quote it.** It is a Docker run with Gemini (3 runs, all 5 targets
  completed, model `gemini-3.5-flash-lite` recorded in its results). Your task said "Docker run with Gemini" has no results file; it does
  exist locally, so `DEMO.md` still says "not measured (no committed results file)". Before this task your working copy of
  `comparison-latest.json` pointed at it (a normal run updates the file); I regenerated the file from `fixture-gemini` as asked, which does not
  touch `docker-gemini/`. If you want it in the repo and on the card, commit that folder and run
  `.\.venv\Scripts\python.exe evaluation\run_benchmark.py latest --from-results evaluation\results\docker-gemini\results.json`, then regenerate
  with `.\.venv\Scripts\python.exe -m evaluation.report evaluation\results\fixture-mock` and `... run_benchmark.py docs`, and update the DEMO lines.
- The two earlier real-site folders (`20261016T061359Z`, `20261016T062147Z`) are untracked; you asked for the newest only. `NOTES.md` cites the
  second one (collector skipped all three apps) as "not committed".
- `evaluation/results/comparison-latest.live-backup.json` is an untracked copy of an older mock comparison; delete it if you do not need it.

## 4. Next manual steps (Command Prompt, repository root)

a. Docker benchmark with Gemini (you run it; it calls the live API). A `docker-gemini` folder already exists locally (see above): decide first
   whether to commit it or re-run:
```
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --source docker --provider gemini --allow-live-llm --min-interval 15 --compare --repeat 3
```
b. Spot-check about 10 of the 83 T6 candidates (`evaluation\results\docker-t6\results.md`) on Ubuntu's security tracker
   (https://ubuntu.com/security/cves, package `apache2`, Ubuntu 22.04). Only that can turn "possible back-port false positive, unverified" into a
   true or false positive.
c. Test the new features in real Chrome (`cd extension`, `npm run build`, load `extension\dist`, then `powershell -ExecutionPolicy Bypass -File
   .\start.ps1`): pairing, wizard, Simple/Detailed view, the "Why grounding matters" card (it should now show provider gemini and "model not
   recorded"), keyboard shortcuts, kill switch.

## 5. Known issues

- The live comparison of `fixture-gemini` has no model name (`not recorded`); every run from now on records it.
- T3 surfaces one CVE more than the oracle (77 vs 76): its rule has a non-numeric bound the oracle cannot judge ("unverifiable"); see
  `docs/RESULTS.md`.
- Real-site precision/recall of 1.0 is against an oracle built from the same NVD data; it shows consistency, not that the CVEs apply. DVWA
  and phpMyAdmin run Debian packages, so their Apache/PHP CVEs are possible back-port false positives, unverified.
- Windows prints LF/CRLF warnings on `git add`; they are harmless.

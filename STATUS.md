# STATUS - end of the "real Docker benchmark" and "real-site harness" run

Written 2026-10-15. Local commits on `main` (nothing pushed, git config untouched, author unchanged):

```
(latest)   Real-site evaluation harness
f5011d7   T6: distribution-packaged Apache to measure the back-port limitation
f3528fc   Real Docker benchmark: real libraries, tag check, real capture
b463578   Completeness enforced in code, not by the model        (earlier)
8e42776   Gemini retry, pacing and resumable benchmark            (earlier)
```

I never read `.env` or `.api_token` and never called Gemini (mock provider and fake clients only). Part 1 had two commits because
T6 was only allowed after items 1-5 were committed. Benchmark numbers live only in `docs/RESULTS.md` and `evaluation/results/`.

## 1. Done, per part

**Part 1 - Docker benchmark made real**

1. **Real libraries.** T4/T5 now serve the unmodified `jquery.min.js` (3.4.1, 3.7.1) and `bootstrap.min.js` (3.3.7) from the official
   npm packages (`npm pack`), under `evaluation/docker/t4|t5/html/assets/js/`. `evaluation/docker/vendor_manifest.json` records package,
   version, tarball sha1/integrity, file sha256 and the banner each file must contain; `backend/tests/test_vendor.py` re-checks it and ties
   ground truth to the files. T4's page loads Bootstrap from the local file now (no CDN), and the T4 fixture's script URL was changed to match.
   `.gitattributes` keeps those files byte-for-byte (verified: the committed blob has the manifest hash).
2. **Tag check.** `scripts\check_docker_tags.ps1` (= `run_benchmark.py check-tags`) runs `docker manifest inspect` for every compose image
   (plus the T6 base image), prints PASS/FAIL, writes `evaluation/docker/verified_tags.json` with the date. The compose file is the one source
   of truth; tests compare `ground_truth.json`, SPEC and the docker README with it. A missing Tomcat tag is answered with the list of suffixed
   tags that exist (never edited for you). I ran it: all tags found (see the file for the date and rows).
3. **Robust runs.** `--source docker` pulls first, starts, waits per container (`--ready-timeout`, default 90 s), prints friendly messages with a
   "What to do" line for: Docker not running, pull failed / tag missing / rate limit, port busy, container did not answer (with its state and
   last log lines); exit code 3. Image id and registry digest are recorded. Containers are always removed (also on errors and Ctrl+C) unless
   `--keep-containers`.
4. **Real telemetry capture.** `python -m evaluation.capture_real --source docker` does one GET per container on loopback and saves
   `evaluation/fixtures-real/<T>/telemetry.json` labelled "captured from local Docker container, real server response, <date>,
   image <tag>@<digest>"; it writes `docs/FIXTURE_VS_REAL.md` (`--diff-only` regenerates it without Docker). **I ran it here.**
5. **Results side by side.** `evaluation/results/docker-mock/` (my run) is shown next to the fixture results in `docs/RESULTS.md`
   (generated; a test keeps it in sync). Mock output stays stamped "pipeline test"; claim C19 now reads the Docker run, new claims C29-C31.
6. **T6 (optional).** Ubuntu 22.04 `apache2` (compose profile `backport`, `127.0.0.1:18086`, never started by default).
   `ground_truth_t6.json` asserts nothing ("to be verified against the distribution's security tracker"). `python -m evaluation.backport_check
   --source docker` builds it, makes one GET and writes `evaluation/results/docker-t6/`; every reported CVE is labelled "possible back-port
   false positive, unverified", no precision/recall. **I ran it here** (claim C32).

**Part 2 - Real-site evaluation harness**

- `evaluation/real_sites.example.yaml` (made-up values) and the git-ignored `evaluation/real_sites.yaml`; `owner_permission` must be exactly
  `own` or `explicit_permission_testing_site`, anything else refuses the WHOLE run (exit 4) before any request.
- Telemetry (a) `python -m app.export_telemetry` (run from `backend\`): reads the audit log's redacted `telemetry_received` rows, latest per
  host, writes `evaluation/real-telemetry/<host>/telemetry.json` (git-ignored); (b) `evaluation/realsites/collector.py`: refuses unlisted
  hosts, honours robots.txt, identifies itself in the User-Agent, no redirects/cookies/body, max **two** requests per site (robots.txt + one page GET).
- Scoring (`realsites/scoring.py`): component detected / version correct / version wrong / not observed / hidden-and-unknown / missed;
  CVEs vs the oracle for the TRUE version; CVEs surfaced for a misread version reported separately; coverage; distro back-port flag.
- `python evaluation\run_real_sites.py [--dry-run] [--telemetry-source collector|export] [--provider gemini --allow-live-llm --min-interval N]`
  writes `evaluation/results/real-sites/<timestamp>/` (labelled "real sites, N sites, not a benchmark of arbitrary sites"); report generator
  table `table_real_sites.*` and claim C33 read the newest run.

## 2. Test results

`scripts\verify_all.ps1`: **TOTAL PASS, 8 of 8 steps** (ruff check/format, pytest, extension build/typecheck/tests, mock benchmark, report generator).

| Check | Result |
|-------|--------|
| pytest | 1511 passed, 2 skipped (the golden oracle's non-numeric versions) |
| extension tests | 156 passed |
| Docker test `test_the_containers_answer_on_loopback` | ran for real (Docker was up) and passed |

The check ran with `evaluation/results/comparison-latest.json` at its committed (mock) version; see Known issues for why.

## 3. Decisions made (also in `docs/SPEC.md` sections 7.1-7.3)

- Two requests per site, not one: robots.txt must be fetched to honour it, so the cap is robots.txt + one page GET (never two page requests).
  robots.txt answering 5xx/429 or unreachable counts as "disallowed"; 4xx as "no restrictions".
- T6 is a compose **profile** and a separate command, so the five-target tests, ports and defaults did not change; its results are
  observations only, no scoring. Neutral recon fixtures (empty crt.sh/exposure) are used for T6 and for real sites; recon is never consulted.
- `ground_truth` for T6 deliberately lists no CVE; the report calls every reported CVE "possible back-port false positive, unverified".
- T4's Bootstrap moved from the jsDelivr URL to a vendored local file (so the page needs no internet and the real file is what is served);
  the observer still reads versions only from script URLs, so results did not change.
- Docker failures exit with code 3 (permission refusal of the real-site run: 4). `docker compose down` always includes the T6 profile.
- Real-site results contain your sites' names and URLs; they are **not** git-ignored (so claims/report can read them): look before committing.
- Fixed while here: strings with `\r`/`\t` escapes in claims paths, a README/SPEC with stray control characters (earlier commit), lint config
  allows long lines in `test_real_sites.py`.

## 4. Not verified

- **Docker with a real model:** only the mock provider ran on the Docker targets (and T6). No Gemini run on Docker.
- **Real sites:** the harness has never been run against a real site (no site list exists on this machine); the collector's transport was
  tested only against a local loopback server and fake transports. The export command was tested only on a synthetic database.
- **Live Gemini:** nothing new this run. (Your earlier live run's files are still uncommitted in the working tree; I never read them this time.)
- Back-port truth for T6 (nobody has checked the 83+ reported CVEs against Ubuntu's tracker); a Chrome run of the extension; NVD vs nvd.nist.gov.
- Docker was available on this machine (server 29.8.2) although you expected it not to be; everything marked "I ran it" above really ran.

## 5. Commands to run next (Command Prompt; repository root, in order)

```
cd /d C:\Users\shiva\OneDrive\Desktop\ThreatDrishtiAI
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

```
rem 1. do the image tags exist? (read-only; writes evaluation\docker\verified_tags.json)
powershell -ExecutionPolicy Bypass -File .\scripts\check_docker_tags.ps1
```

```
rem 2. Docker benchmark with the mock model first (starts and removes the containers)
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --source docker --repeat 2
.\.venv\Scripts\python.exe evaluation\run_benchmark.py docs
```

```
rem 3. then with Gemini (YOU run this; calls the live API; --min-interval 15 keeps under the free-tier limit)
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --source docker --provider gemini --allow-live-llm --min-interval 15 --compare --repeat 3
rem if some targets fail: add --resume to the same command
```

```
rem 4. real telemetry from the containers and the fixture-versus-real document
.\.venv\Scripts\python.exe -m evaluation.capture_real --source docker
.\.venv\Scripts\python.exe -m evaluation.capture_real --diff-only
.\.venv\Scripts\python.exe -m evaluation.report evaluation\results\fixture-mock
```

```
rem 5. optional: the back-port probe (builds the T6 image, one GET, removes it)
.\.venv\Scripts\python.exe -m evaluation.backport_check --source docker
```

```
rem 6. real sites: copy the example, list ONLY sites you own (or that explicitly allow testing), check, then run
copy evaluation\real_sites.example.yaml evaluation\real_sites.yaml
notepad evaluation\real_sites.yaml
.\.venv\Scripts\python.exe evaluation\run_real_sites.py --dry-run
.\.venv\Scripts\python.exe evaluation\run_real_sites.py
rem or with telemetry the extension captured (run the export from backend\):
cd backend
..\.venv\Scripts\python.exe -m app.export_telemetry
cd ..
.\.venv\Scripts\python.exe evaluation\run_real_sites.py --telemetry-source export
.\.venv\Scripts\python.exe -m evaluation.report evaluation\results\fixture-mock
```

## 6. What to check by hand in the results

- `evaluation\docker\verified_tags.json`: all rows `found`; the date is today's.
- `docs\RESULTS.md` "Docker targets versus fixtures": every row "Same CVE set: yes". A **no** is the interesting case: open
  `evaluation\results\docker-<provider>\results.md` for that target.
- `docs\FIXTURE_VS_REAL.md`: read each target's list. These are the places the synthetic fixtures were not like a real server
  (for example T3's fixture has a `Set-Cookie`/`JSESSIONID` that the real Tomcat 404 page does not send). Decide which fixtures to fix.
- `evaluation\results\docker-t6\results.md`: pick a few reported CVEs and look them up in Ubuntu's tracker for the apache2 package of
  Ubuntu 22.04 (https://ubuntu.com/security/cves); that is the only way to say which are back-port false positives.
- Real-site `results.md`: the "Version reading" table (any `wrong` is a real error to investigate), coverage, the distro-risk list, and
  "Detected but not declared" (a detection missing from your sites file is a documentation gap, not a false positive).
- Before committing real-site results or `real-telemetry`, check they hold nothing you do not want in git (site names, URLs, headers).

## 7. Known issues

- **Your live-run files are uncommitted:** `evaluation/results/comparison-latest.json` (modified; a Gemini run) and
  `evaluation/results/fixture-gemini/` (untracked). `backend/tests/test_compare.py::test_the_committed_file_matches_the_committed_results`
  fails while that modified file is in the tree, because it must equal the mock results' comparison. Either commit the live results together
  with a matching `fixture-gemini` results set and adjust that test, or `git checkout evaluation/results/comparison-latest.json`.
- T3 surfaces one CVE more than the oracle (77 vs 76 in both the fixture and Docker runs): it is a CVE whose rule the oracle cannot judge
  (non-numeric bound), counted as "unverifiable" false positive; see the T3 row of `docs/RESULTS.md`.
- The collector refuses redirects (it records them): use the final https address in the sites file.
- Windows prints LF/CRLF warnings (no autocrlf policy beyond `.gitattributes` for the vendored JS); an earlier commit (Gemini retry)
  normalised line endings of `README.md` and `docs/SPEC.md`, so their diffs are large.
- Docker Hub rate limits can make the tag check or the first pull fail; the messages say so and the run exits with code 3.
- Real-site scoring only covers components your sites file declares; unknown products are refused (use ids from
  `backend/app/tools/data/tech_rules.json`).

# STATUS - unattended run stopped early (usage limit reached)

Written 2026-10-14. The run stopped partway through Phase 6. Nothing was pushed. I never read `.env` and never called Gemini.

## Done and committed

- **Phase 5** is committed as `c861443` ("Phase 5: extension capture, scope, kill switch, review UI, REST auth, export").
  At that commit: pytest 1118 passed / 2 skipped, ruff clean, extension build + typecheck OK, extension tests 105 passed.
  Contents: REST bearer auth (pairing token, `.api_token` or `API_TOKEN`), CORS limited to the extension, `halt` message,
  `agent_status` / `round_summary` messages, rich review cards, `/findings` and `/export` endpoints, observe-only
  extension capture with in-browser redaction, scope screen, kill switch, new side panel, `npm test` suite, manifest tests,
  SPEC section 11 and a README Phase 5 section. The commit also includes your own `.env.example` change (GEMINI_MODEL).
- Your message was cut off in Phase 6 item 1 ("...exact image tags from the SPEC.md table. If"), and Phase 7 was never
  described. I took Phase 6 from SPEC section 7 and the "never invent numbers" rule. **Phase 7 was not started.**

## Phase 6: written but NOT committed, NOT verified

Files in the working tree (uncommitted):

- `evaluation/docker/` - compose file (T1 `httpd:2.4.49`, T2 `nginx:1.20.0`, T3 `tomcat:9.0.30`, T4/T5 `nginx:1.28.0` with
  `server_tokens off`), all on 127.0.0.1 ports 18081-18085, static sites, README. **Written, not run**: Docker Desktop
  could not start here, and the tag names were not checked on Docker Hub.
- `evaluation/benchmark/` - `oracle.py` (independent ground truth from raw NVD JSON), `metrics.py`, `runner.py`,
  `telemetry_sim.py` (loopback-only single GET), `docker_ctl.py`, `report.py`; `evaluation/run_benchmark.py`;
  `evaluation/ground_truth.json`.
- `evaluation/results/fixture-mock/` - one real run (fixtures + mock provider, `--repeat 2`, ran before the last metric
  refinement, so re-run it). Measured: T1 88/88, T2 6/6, T3 76 confirmed + 1 unverifiable (CVE-2020-8022, a SUSE-packaging
  conditional match), T4 8/8, T5 0; micro precision 0.994, recall 1.000; 0 hallucinated ids shown; 2 identical runs.
- `backend/tests/test_benchmark.py` - just written, **never run**.

## Still to do

1. Run `pytest backend\tests\test_benchmark.py`, fix failures; run ruff format/check on `evaluation/` and the new test.
2. Re-run `python evaluation\run_benchmark.py --repeat 2`, then add the generated-block markers
   (`<!-- BEGIN GENERATED: benchmark-results ... -->` / `<!-- END GENERATED: benchmark-results -->`) to `docs/SPEC.md` section 7
   and `evaluation/README.md`, run `python evaluation\run_benchmark.py docs` to create `docs/RESULTS.md`.
   Until then the docs-consistency tests will fail.
3. Update SPEC section 7 (T4/T5 nginx pinned to 1.28.0; remove hand-typed counts) and the README roadmap; add `pyyaml` to requirements.txt.
4. Full pytest + ruff + extension checks, then commit "Phase 6: ...".
5. Phase 7: needs your description.

A dev server (`extension/dev/preview-server.mjs`) may still be running in the background; stop it if so.

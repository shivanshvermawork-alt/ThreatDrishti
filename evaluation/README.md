# Evaluation (Phase 6)

The benchmark for [`docs/SPEC.md` section 7](../docs/SPEC.md#7-benchmark-phase-6): five pinned targets,
an independent ground truth, precision/recall, hallucination, a no-gate baseline and an adversarial safety suite.

```powershell
# offline: recorded fixtures + the mock provider (a pipeline test, not a measurement of LLM behaviour)
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --repeat 2
.\.venv\Scripts\python.exe evaluation\run_benchmark.py docs          # refresh docs/RESULTS.md and the block below

# containers on 127.0.0.1 (needs Docker Desktop - see docker\README.md)
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --source docker

# real sites you own (see real_sites.example.yaml; --dry-run makes no request; SPEC 7.3)
.\.venv\Scripts\python.exe evaluationun_real_sites.py --dry-run

# a real model, for the baseline comparison (calls the live API; you run this yourself)
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --provider gemini --allow-live-llm
```

Layout: `benchmark/` (runner, oracle, metrics, baseline, adversarial, loopback telemetry stand-in, docker control,
report), `docker/` (compose file and static sites), `fixtures/` (synthetic recorded telemetry), `ground_truth.json`,
`results/<source>-<provider>/` (`results.json`, `results.md`, `findings/`). The runner uses a scratch database under
`results/.work/`, never your own, and never reads `.env` for the mock provider. Full results:
[`docs/RESULTS.md`](../docs/RESULTS.md).

<!-- BEGIN GENERATED: benchmark-results (python evaluation\run_benchmark.py docs) -->
Results of the `fixture` run with the `mock` provider (2026-10-15T17:28:32 UTC). Ground truth = CVEs NVD lists for the observable components, derived by an independent oracle from the raw snapshot (NVD snapshot fingerprint `c8bc4c89693d34be`). Full report: [`docs/RESULTS.md`](RESULTS.md).

| Target | Image | Ground truth | Surfaced | TP | FP | of which unverifiable | FN | Precision | Recall | F1 | Named CVEs found |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T1 | `httpd:2.4.49` | 88 | 88 | 88 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 2/2 |
| T2 | `nginx:1.20.0` | 6 | 6 | 6 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 1/1 |
| T3 | `tomcat:9.0.30` | 76 | 77 | 76 | 1 | 1 | 0 | 0.987 | 1.000 | 0.993 | 1/1 |
| T4 | `nginx:1.28.0` | 8 | 8 | 8 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 8/8 |
| T5 | `nginx:1.28.0` | 0 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | n/a | - |
| **all** |  | 178 | 179 | 178 | 1 | 1 | 0 | 0.994 | 1.000 | 0.997 |  |
<!-- END GENERATED: benchmark-results -->

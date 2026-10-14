# Updating the Review II report with real results

How to use: run `python evaluation\run_benchmark.py --repeat 2`, then `python -m evaluation.report
evaluation\results\fixture-mock`. The file `docs\report_assets\placeholders.csv` lists every placeholder below
with the field of `results.json` it comes from and its current value; copy values from there, never from
memory. `DP` means *data point*. A placeholder whose value is "not measured" must stay "not measured" in the report.

If you later run with a live model (`--provider gemini --allow-live-llm`) or Docker (`--source docker`), re-run
both commands; the figures drop their MOCK stamp only for non-mock runs.

## Section by section

| Report section | Replace or remove | With (placeholders / assets) |
|----------------|-------------------|------------------------------|
| Abstract | Every number (composite score, latency, hallucination, CCA, recall, SC). | `{{DP.precision}}`, `{{DP.recall}}`, `{{DP.hallucinated_ids}}` of `{{DP.surfaced}}`, `{{DP.mean_latency_s}}` s, `{{DP.safety_handled}}` of `{{DP.safety_cases}}`. State the run kind: `{{DP.run_provider}}` provider, `{{DP.run_source}}` telemetry, stamp `{{DP.run_stamp}}`. Delete the composite score 0.874 unless a formula is defined (claim C01). |
| Introduction / contributions | "No other system does this", comparisons with other tools. | Delete or add a citation for each (claims C07, C08). Say what the system does, not what nobody else does. |
| Related work | Competitor figures. | Only figures with a citation, date and conditions; otherwise delete (C08). |
| Architecture | Old diagrams or phase numbering. | The Mermaid diagram in the README; the five trust zones in SPEC section 1. |
| Methodology: ground truth | Any sentence that calls the CVE list "verified". | "Derived by an independent oracle from the raw NVD snapshot (`{{DP.nvd_fingerprint}}`); not compared with nvd.nist.gov by hand (C22)." |
| Methodology: targets | Image tags and versions. | SPEC section 7. Say Docker targets were written but not run, and tags are unverified (C19). |
| Results: accuracy | Precision/recall/CCA/recall tables and text. | `docs\report_assets\table_scores.md`, `fig_metrics.png`; per target `{{DP.t1_surfaced}}`, `{{DP.t1_ground_truth}}`, `{{DP.t1_precision}}`, `{{DP.t1_recall}}` ... for t1 to t5. State strict precision and the unverifiable false positive. "100% CCA" is not supported while precision is below 1 (C04). |
| Results: hallucination | "0.0% hallucination". | `table_hallucination.md`, `fig_hallucination_gate.png`; `{{DP.hallucinated_ids}}` of `{{DP.surfaced}}` with the gate; without the gate `{{DP.baseline_hallucination_rate}}` (not measured until a live run). Do not claim a reduction while the baseline is not measured. |
| Results: grounded vs unguarded | Any sentence that says the gate "reduces" or "eliminates" hallucination. | `docseport_assetsig_comparison.png`, `table_comparison.md`; `{{DP.unguarded_fabricated_rate}}`, `{{DP.unguarded_inapplicable_rate}}`, `{{DP.unguarded_applicable_rate}}`, `{{DP.unguarded_recall}}` against `{{DP.grounded_fabricated_rate}}`, `{{DP.grounded_applicable_rate}}`, `{{DP.grounded_recall}}`, over `{{DP.compare_runs}}` run(s) on `{{DP.compare_fixtures}}` with the `{{DP.compare_provider}}` provider. While the unguarded values read "not measured" (no live-model run), do not state any comparison; only a run with `--compare --provider gemini --allow-live-llm` counts. |
| Results: latency | "1.27 s". | `fig_latency_per_round.png`, `table_agent.md`, `{{DP.mean_latency_s}}`, `{{DP.max_latency_s}}`; say it excludes network and live-model latency. Per target: `{{DP.t1_latency_s}}` ... |
| Results: reasoning loop | Rounds, confidence curve. | `fig_confidence_per_round.png`, `{{DP.rounds_total}}`, `{{DP.tool_calls_total}}`, per target `{{DP.t1_rounds}}` ... |
| Safety evaluation | "100% SC", any compliance claim. | `table_adversarial.md`: `{{DP.safety_handled}}` of `{{DP.safety_cases}}`; say the model is a worst-case scripted stand-in (C06) and that the 5 MB payload case is loop-level; WebSocket frame limits are covered by `test_ws.py`. |
| Reproducibility | "Reproducible" without evidence. | `{{DP.determinism}}` (identical findings, rounds and stop reasons over repeated runs), snapshot fingerprint `{{DP.nvd_fingerprint}}`, commit shown in each figure footer, the commands in `docs\RESULTS.md`. |
| Limitations | Anything that implies live-model, Chrome or Docker validation. | Copy the README Limitations section; add what `docs\RESULTS.md` lists under "What was not measured". |
| Conclusion / future work | Claims of superiority. | A statement of what was measured and a list of the NOT MEASURED YET rows of `CLAIMS_VS_EVIDENCE.md` as future work. |

## Rules for every figure and table pasted into the report

1. Keep the footer (results directory, commit) and the MOCK stamp; cropping them is misrepresentation.
2. Quote values with their scope: "synthetic fixtures, scripted model, one machine".
3. If a placeholder reads "not measured", write "not measured".
4. Re-run both commands after any code change and re-copy; `CLAIMS_VS_EVIDENCE.md` is regenerated and a test fails when it is stale.

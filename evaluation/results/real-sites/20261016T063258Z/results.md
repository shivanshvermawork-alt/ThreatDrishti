# Real-site evaluation

**REAL SITES, 3 SITES, NOT A BENCHMARK OF ARBITRARY SITES**

**PIPELINE TEST, NOT A MEASUREMENT OF LLM BEHAVIOUR**

- Started 2026-10-16T06:32:52+00:00 UTC; provider `mock`; telemetry source `export`; NVD snapshot `c8bc4c89693d34be`.
- crt.sh and exposure data were NOT consulted (neutral placeholder fixtures).
- Every site was listed with `owner_permission` of `own` or `explicit_permission_testing_site`; the true components come from the sites file (their source is named per component).

## Version reading

Sites listed 3, scored 3.

| Outcome | Components |
| --- | --- |
| correct | 4 |
| wrong | 0 |
| not observed | 1 |
| unknown correct | 0 |
| unverifiable | 0 |
| missed | 1 |

- `correct`: version read equals the true version. `wrong`: a version was read and it is not the true one (an error). `not observed`: the true version is known, the system reported none. `unknown correct`: the true version is hidden and the system reported none. `unverifiable`: hidden truth but a version was asserted. `missed`: component not detected.

Coverage (share of scored sites that expose at least one version): 3 of 3 (100%).

## CVEs against the oracle for the TRUE version

Components with a correct version: 4. TP 166, FP 0, FN 0; precision 1.000, recall 1.000, F1 1.000.

CVEs surfaced for a misread version: 0 (of which not in the true version's set: 0). These are reported separately and are not part of precision or recall.

## Distribution back-port risk

Sites whose headers look like a distribution package (fixes may be back-ported; their CVEs are **possible back-port false positives, unverified**): local-dvwa, local-phpmyadmin.

## Per site

| Site | Permission | Status | Component | Version outcome | CVEs vs oracle (true version) |
| --- | --- | --- | --- | --- | --- |
| local-dvwa | own | scored | apache_httpd (true 2.4.25, read 2.4.25) | correct | TP 119 / FP 0 / FN 0 |
| local-dvwa | own | scored | php (true 7.0.30, read none) | missed | 0 surfaced; not scored: no version was reported |
| local-jenkins | own | scored | jenkins (true 2.541.3, read 2.541.3) | correct | TP 26 / FP 0 / FN 0 |
| local-phpmyadmin | own | scored | phpmyadmin (true 5.2.3, read none) | not_observed | 0 surfaced; not scored: no version was reported |
| local-phpmyadmin | own | scored | apache_httpd (true 2.4.68, read 2.4.68) | correct | TP 20 / FP 0 / FN 0 |
| local-phpmyadmin | own | scored | php (true 8.3.35, read 8.3.35) | correct | TP 1 / FP 0 / FN 0 |

## Detected but not declared in the sites file (not scored)

- local-jenkins: jetty 12.1.5
- local-phpmyadmin: jquery 3.7.1, jquery_ui 1.13.3, bootstrap (no version)

## Not measured

- how the pipeline fares on sites that are not in this list
- components that a site runs but the sites file does not declare (listed as undeclared detections, never scored)
- whether CVEs surfaced for distribution packages are really fixed by back-ports (flagged, unverified)

## Limits

- The true components are only as good as the sites file; the ground truth for CVEs is derived from the same NVD data the system uses (independent code, same source).
- real sites, 3 sites, not a benchmark of arbitrary sites. A high score here says nothing about other sites.

**real sites, 3 sites, not a benchmark of arbitrary sites** (20261016T063258Z)

| Site | Permission | Status | Component | Version outcome | CVEs vs oracle (true version) |
| --- | --- | --- | --- | --- | --- |
| local-dvwa | own | scored | apache_httpd (true 2.4.25, read 2.4.25) | correct | TP 119 / FP 0 / FN 0 |
| local-dvwa | own | scored | php (true 7.0.30, read none) | missed | 0 surfaced; not scored: no version was reported |
| local-jenkins | own | scored | jenkins (true 2.541.3, read 2.541.3) | correct | TP 26 / FP 0 / FN 0 |
| local-phpmyadmin | own | scored | phpmyadmin (true 5.2.3, read none) | not_observed | 0 surfaced; not scored: no version was reported |
| local-phpmyadmin | own | scored | apache_httpd (true 2.4.68, read 2.4.68) | correct | TP 20 / FP 0 / FN 0 |
| local-phpmyadmin | own | scored | php (true 8.3.35, read 8.3.35) | correct | TP 1 / FP 0 / FN 0 |

# T6 (optional): distribution-packaged Apache

Apache installed with `apt-get install apache2` on `ubuntu:22.04`. It exists to measure one known limitation
honestly: distributions **back-port** security fixes without changing the upstream version number, so the
CVEs the matcher reports for `Apache/2.4.52 (Ubuntu)` are only *possible* false positives until they are
checked in the distribution's security tracker.

* It is a compose **profile** (`backport`): the normal benchmark never starts it.
* `ground_truth_t6.json` asserts **nothing**: "to be verified against the distribution's security tracker".
* Run it with `python -m evaluation.backport_check --source docker` (builds the image, one `GET /` on
  `127.0.0.1:18086`, removes the container). Results: `evaluation\results\docker-t6\results.md`.
* To turn it into a scored target someone has to look each CVE up (for example at
  https://ubuntu.com/security/cves) for the Ubuntu release and package version in the image, and record
  the outcome with its source.

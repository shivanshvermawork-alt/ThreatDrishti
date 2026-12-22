# Script-URL version detection

30 URLs with a known library and version, 10 URLs with no version (the right answer is none). Hand-written corpus: it checks URL parsing, not real-world frequency.

| Detector | Correct version | Wrong version | Missed | Versions invented on no-version URLs |
|---|---|---|---|---|
| Project rules (before) | 20/30 | 0 | 10 | 0/10 |
| Retire.js URL patterns | 30/30 | 0 | 0 | 0/10 |
| Both together | 30/30 | 0 | 0 | 0/10 |
## What changed

* `backend/app/recon/retire_js.py` reads library and version from script URLs using the Retire.js
  `uri` and `filename` patterns (62 libraries, 578 advisories, Apache-2.0, trimmed by
  `scripts/build_retire_data.py`), plus generic `name@version` (jsDelivr, unpkg) and
  `/ajax/libs/name/version/` (cdnjs, Google) patterns for every library.
* `fingerprint_technologies` now returns `js_libraries`. Each entry has `verified: false`. The
  advisories are Retire.js's own ranges. They are hints for the reviewer, never findings: the CVE gate
  and the NVD snapshot still decide what is shown as a finding.
* A version is reported only when the URL holds one. Query strings (`?ver=`) are ignored.

## What this does not show

* The generic CDN patterns were added after the first run missed two URLs (backbone, swiper), so 30/30
  is a regression gate and not a measurement. Real-site coverage is in `EVALUATION_PROTOCOL.md`.
* Only script URLs are used. Libraries bundled into `app.js`, or served without a version in the path,
  stay invisible. Hash and file-content matching need the script body, which the extension does not
  capture yet.
* Retire.js's advisory list is not NVD. Where it lists a CVE the NVD snapshot lacks, it stays a hint.

## Wappalyzer on the same URLs

Measured once (22 Dec 2026) with the enthec/webappanalyzer rule files, reading script URLs only:
12/30 correct version, 0 wrong, 18 with no version, 0 versions invented on the 10 no-version URLs.
Wappalyzer reads far more evidence on a full page (HTML, meta tags, JS globals); this is the
URL-only slice, the evidence this extension has. Do not quote it as "Wappalyzer is worse".

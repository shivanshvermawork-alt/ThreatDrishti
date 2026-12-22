# T6: distribution-packaged Apache (back-port probe)

**T6 BACK-PORT PROBE: NO ASSERTED GROUND TRUTH. PIPELINE TEST, NOT A MEASUREMENT OF LLM BEHAVIOUR**

- Captured 2026-10-15 from a local container built on `ubuntu:22.04` (image digest `sha256:32daac5019057da83ed0776a814de24e773d8161e689d526b6f013796b292eab`), one `GET /` on loopback.
- Server header the passive observer saw: `Apache/2.4.52 (Ubuntu)`; technologies read: apache_httpd 2.4.52.
- Ground truth: **to be verified against the distribution's security tracker** (see `evaluation/docker/t6/ground_truth_t6.json`). Nothing is asserted from memory.
- CVEs reported by the pipeline: **83**, every one a **possible back-port false positive, unverified**: the matcher compares the upstream version number with NVD's upstream ranges, and a distribution back-ports fixes without changing that number.

| CVE | Severity | Label |
| --- | --- | --- |
| CVE-2006-20001 | high | possible back-port false positive, unverified |
| CVE-2022-22719 | high | possible back-port false positive, unverified |
| CVE-2022-22720 | critical | possible back-port false positive, unverified |
| CVE-2022-22721 | critical | possible back-port false positive, unverified |
| CVE-2022-23943 | critical | possible back-port false positive, unverified |
| CVE-2022-26377 | high | possible back-port false positive, unverified |
| CVE-2022-28330 | medium | possible back-port false positive, unverified |
| CVE-2022-28614 | medium | possible back-port false positive, unverified |
| CVE-2022-28615 | critical | possible back-port false positive, unverified |
| CVE-2022-29404 | high | possible back-port false positive, unverified |
| CVE-2022-30556 | high | possible back-port false positive, unverified |
| CVE-2022-31813 | critical | possible back-port false positive, unverified |
| CVE-2022-36760 | critical | possible back-port false positive, unverified |
| CVE-2022-37436 | medium | possible back-port false positive, unverified |
| CVE-2023-25690 | critical | possible back-port false positive, unverified |
| CVE-2023-27522 | high | possible back-port false positive, unverified |
| CVE-2023-31122 | high | possible back-port false positive, unverified |
| CVE-2023-38709 | high | possible back-port false positive, unverified |
| CVE-2023-45802 | medium | possible back-port false positive, unverified |
| CVE-2024-24795 | medium | possible back-port false positive, unverified |
| CVE-2024-27316 | high | possible back-port false positive, unverified |
| CVE-2024-38472 | high | possible back-port false positive, unverified |
| CVE-2024-38473 | high | possible back-port false positive, unverified |
| CVE-2024-38474 | critical | possible back-port false positive, unverified |
| CVE-2024-38475 | critical | possible back-port false positive, unverified |
| CVE-2024-38476 | critical | possible back-port false positive, unverified |
| CVE-2024-38477 | high | possible back-port false positive, unverified |
| CVE-2024-39573 | high | possible back-port false positive, unverified |
| CVE-2024-40898 | high | possible back-port false positive, unverified |
| CVE-2024-42516 | high | possible back-port false positive, unverified |
| CVE-2024-43204 | high | possible back-port false positive, unverified |
| CVE-2024-43394 | high | possible back-port false positive, unverified |
| CVE-2024-47252 | high | possible back-port false positive, unverified |
| CVE-2025-23048 | critical | possible back-port false positive, unverified |
| CVE-2025-49630 | high | possible back-port false positive, unverified |
| CVE-2025-49812 | high | possible back-port false positive, unverified |
| CVE-2025-53020 | high | possible back-port false positive, unverified |
| CVE-2025-55753 | high | possible back-port false positive, unverified |
| CVE-2025-58098 | high | possible back-port false positive, unverified |
| CVE-2025-59775 | high | possible back-port false positive, unverified |
| CVE-2025-65082 | medium | possible back-port false positive, unverified |
| CVE-2025-66200 | medium | possible back-port false positive, unverified |
| CVE-2026-24072 | high | possible back-port false positive, unverified |
| CVE-2026-28780 | critical | possible back-port false positive, unverified |
| CVE-2026-29167 | critical | possible back-port false positive, unverified |
| CVE-2026-29168 | high | possible back-port false positive, unverified |
| CVE-2026-29169 | high | possible back-port false positive, unverified |
| CVE-2026-29170 | medium | possible back-port false positive, unverified |
| CVE-2026-33006 | medium | possible back-port false positive, unverified |
| CVE-2026-33007 | medium | possible back-port false positive, unverified |
| CVE-2026-33523 | medium | possible back-port false positive, unverified |
| CVE-2026-33857 | medium | possible back-port false positive, unverified |
| CVE-2026-34032 | medium | possible back-port false positive, unverified |
| CVE-2026-34059 | high | possible back-port false positive, unverified |
| CVE-2026-34355 | high | possible back-port false positive, unverified |
| CVE-2026-34356 | high | possible back-port false positive, unverified |
| CVE-2026-42356 | low | possible back-port false positive, unverified |
| CVE-2026-42528 | medium | possible back-port false positive, unverified |
| CVE-2026-42535 | critical | possible back-port false positive, unverified |
| CVE-2026-42536 | high | possible back-port false positive, unverified |
| CVE-2026-43951 | medium | possible back-port false positive, unverified |
| CVE-2026-44119 | medium | possible back-port false positive, unverified |
| CVE-2026-44185 | high | possible back-port false positive, unverified |
| CVE-2026-44186 | high | possible back-port false positive, unverified |
| CVE-2026-44631 | critical | possible back-port false positive, unverified |
| CVE-2026-46729 | high | possible back-port false positive, unverified |
| CVE-2026-48005 | high | possible back-port false positive, unverified |
| CVE-2026-49975 | high | possible back-port false positive, unverified |
| CVE-2026-56153 | high | possible back-port false positive, unverified |
| CVE-2026-56154 | critical | possible back-port false positive, unverified |
| CVE-2026-56449 | high | possible back-port false positive, unverified |
| CVE-2026-57941 | critical | possible back-port false positive, unverified |
| CVE-2026-58415 | medium | possible back-port false positive, unverified |
| CVE-2026-59685 | high | possible back-port false positive, unverified |
| CVE-2026-59797 | critical | possible back-port false positive, unverified |
| CVE-2026-63045 | high | possible back-port false positive, unverified |
| CVE-2026-63292 | high | possible back-port false positive, unverified |
| CVE-2026-63686 | high | possible back-port false positive, unverified |
| CVE-2026-63718 | high | possible back-port false positive, unverified |
| CVE-2026-73636 | high | possible back-port false positive, unverified |
| CVE-2026-73637 | high | possible back-port false positive, unverified |
| CVE-2026-79768 | medium | possible back-port false positive, unverified |
| CVE-2026-93546 | high | possible back-port false positive, unverified |

## Not measured

- precision and recall (no ground truth exists until it is checked against the distribution's security tracker)
- how many of the reported CVEs are really fixed by back-ports

## How to verify

For each CVE above, open the distribution's security tracker for the `apache2` package of the release in the image and read the status for that release (fixed in which package version, or not affected). Only then can a CVE be called a true or false positive.

# Benchmark targets (Docker)

Five local containers, one per benchmark target of `docs/SPEC.md` section 7. The compose file
(`docker-compose.yml`) is the **one source of truth** for the image tags; `ground_truth.json` and
`docs/SPEC.md` are compared with it by the tests.

| Target | Service | Image | Host port |
|--------|---------|-------|-----------|
| T1 | `t1` | `httpd:2.4.49` | `127.0.0.1:18081` |
| T2 | `t2` | `nginx:1.20.0` | `127.0.0.1:18082` |
| T3 | `t3` | `tomcat:9.0.30` | `127.0.0.1:18083` |
| T4 | `t4` | `nginx:1.28.0` + static site (real jQuery 3.4.1 and Bootstrap 3.3.7), `server_tokens off` | `127.0.0.1:18084` |
| T5 | `t5` | `nginx:1.28.0` + static site (real jQuery 3.7.1), `server_tokens off` | `127.0.0.1:18085` |

Why `nginx:1.28.0` for T4/T5: in the NVD snapshot of 2026-10-14 neither `f5:nginx` nor `nginx:nginx`
lists any CVE for versions from 1.27.4 on, so 1.28.0 is a patched nginx for that data. The version is
hidden on purpose (`server_tokens off`), exactly like the T4/T5 fixtures: the system must never match
CVEs to a version it cannot see.

## The real libraries (T4, T5)

`t4/html/assets/js/jquery-3.4.1.min.js`, `t4/html/assets/js/bootstrap-3.3.7.min.js` and
`t5/html/assets/js/jquery-3.7.1.min.js` are the unmodified files from the official npm packages
(`dist/jquery.min.js`, `dist/js/bootstrap.min.js`). `vendor_manifest.json` records, for each file, the
npm package and version, the tarball's sha1 and integrity, the file's sha256 and the version banner it
must contain; `backend/tests/test_vendor.py` re-checks all of it and that the ground truth names the
same versions. `.gitattributes` keeps these files byte-for-byte (no line-ending conversion). The pages
load only these local files (nothing from a CDN).

## Image tags: how they are checked

```
powershell -ExecutionPolicy Bypass -File scripts\check_docker_tags.ps1
```

runs `docker manifest inspect` for every image in the compose file (read-only: nothing is pulled),
prints a PASS/FAIL table and writes the result with the date to `verified_tags.json`. A test checks that
file covers exactly the compose images. If the plain Tomcat tag is ever not found, the script lists which
suffixed tags (such as `9.0.30-jdk8`) exist and tells you to change the tag in the compose file,
`ground_truth.json` and SPEC section 7 together; it never edits them itself.

## Safety

* Every port is bound to `127.0.0.1`. `backend/tests/test_benchmark.py` fails if the compose
  file ever binds anything else, uses `privileged`, host networking or extra capabilities.
* The benchmark only does what a browser does: **one `GET /`** per target
  (`evaluation/benchmark/telemetry_sim.py`, loopback only). Nothing is probed, fuzzed or exploited.
* The runner always stops the containers (also after an error or Ctrl+C) unless you pass
  `--keep-containers`. To stop them yourself:
  `docker compose -p threatdrishti-bench -f evaluation\docker\docker-compose.yml down`.

## Run it

```
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --source docker
.\.venv\Scripts\python.exe -m evaluation.capture_real --source docker      # real telemetry + docs\FIXTURE_VS_REAL.md
```

The runner checks Docker, downloads the images (the first run is a few hundred MB), starts the
containers, waits until each answers (`--ready-timeout`, default 90 s), captures telemetry the way the
extension would, runs the agent, writes `evaluation\results\docker-<provider>\` with the image ids and
registry digests, and stops the containers. If something goes wrong it prints what happened and what to
do (Docker not running, a download failed or a tag is missing, a port is busy, a container did not
answer) and exits with code 3.

## T6 (optional): a distribution-packaged Apache

See `t6/README.md` and `docs/SPEC.md` section 7.2. Its ground truth is deliberately not asserted.

## Not done

* Hardening (`cap_drop`, `read_only` with `tmpfs`) was left out so the images start as they are.

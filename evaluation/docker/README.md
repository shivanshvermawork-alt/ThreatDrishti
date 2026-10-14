# Benchmark targets (Docker)

Five local containers, one per benchmark target of `docs/SPEC.md` section 7. **Written, not run**:
Docker Desktop could not start in the environment where this was developed, so nothing here has been
started yet and the image tags have not been checked against Docker Hub.

| Target | Service | Image | Host port |
|--------|---------|-------|-----------|
| T1 | `t1` | `httpd:2.4.49` | `127.0.0.1:18081` |
| T2 | `t2` | `nginx:1.20.0` | `127.0.0.1:18082` |
| T3 | `t3` | `tomcat:9.0.30` | `127.0.0.1:18083` |
| T4 | `t4` | `nginx:1.28.0` + static site (jQuery 3.4.1, Bootstrap 3.3.7), `server_tokens off` | `127.0.0.1:18084` |
| T5 | `t5` | `nginx:1.28.0` + static site (jQuery 3.7.1), `server_tokens off` | `127.0.0.1:18085` |

Why `nginx:1.28.0` for T4/T5: in the NVD snapshot of 2026-10-14 neither `f5:nginx` nor `nginx:nginx`
lists any CVE for versions from 1.27.4 on, so 1.28.0 is a patched nginx for that data. The version is
hidden on purpose (`server_tokens off`), exactly like the T4/T5 fixtures: the system must never match
CVEs to a version it cannot see. The JavaScript files in `t4/html/assets/js` and `t5/html/assets/js`
are small **stand-ins** that only set the version global; they are not the real libraries.

## Image tags: what was verified

Docker could not start here, so **no tag was verified against Docker Hub**. Status of each:

| Tag | Status |
|-----|--------|
| `httpd:2.4.49` | UNVERIFIED tag |
| `nginx:1.20.0` | UNVERIFIED tag |
| `tomcat:9.0.30` | UNVERIFIED tag (Tomcat images are often tagged with a JDK suffix such as `9.0.30-jdk8`; if the pull fails, change it here, in `ground_truth.json` and in SPEC section 7) |
| `nginx:1.28.0` | UNVERIFIED tag |

Check with `docker manifest inspect <tag>` (or by pulling) and update this table with the date.

## Safety

* Every port is bound to `127.0.0.1`. `backend/tests/test_benchmark.py` fails if the compose
  file ever binds anything else, uses `privileged`, host networking or extra capabilities.
* The benchmark only does what a browser does: **one `GET /`** per target
  (`evaluation/benchmark/telemetry_sim.py`, loopback only). Nothing is probed, fuzzed or exploited.
* Stop the containers when you are done: `docker compose -p threatdrishti-bench -f
  evaluation\docker\docker-compose.yml down` (the runner does this for you).

## Run it

```powershell
# from the repository root, with Docker Desktop running
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --source docker
```

The first run downloads the five images (a few hundred MB). The runner starts the containers, waits
until each answers, captures telemetry the way the extension would, runs the agent, writes
`evaluation\results\docker-mock\`, and stops the containers. Image ids are recorded in the results.

## To check on the first run

* that `tomcat:9.0.30`, `httpd:2.4.49`, `nginx:1.20.0` and `nginx:1.28.0` exist on Docker Hub (if a
  tag is gone, change it here, in `evaluation/ground_truth.json` and in SPEC section 7 together; the
  tests compare the three);
* that T3's `/` really is Tomcat's 404 page with the version in the footer;
* possible hardening (`cap_drop`, `read_only` with `tmpfs`) was left out because it could not be
  tested here and would risk containers that do not start.

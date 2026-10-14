# Demo script (5-7 minutes)

Goal: show that the system finds known-vulnerable software from what a browser already receives, that a
human decides, and that its safety limits are enforced by code. Every number you quote must come from
[`RESULTS.md`](RESULTS.md) or [`CLAIMS_VS_EVIDENCE.md`](CLAIMS_VS_EVIDENCE.md); do not quote others. The
default demo uses the offline **mock** model (a scripted stand-in), so say so: it shows the pipeline, not
how a language model behaves.

## Pre-demo checklist (do this 30 minutes before)

- [ ] `powershell -ExecutionPolicy Bypass -File .\scripts\verify_all.ps1` ends with `TOTAL: PASS`.
- [ ] NVD data is loaded: `cd backend; ..\.venv\Scripts\python.exe -m app.nvd status` lists the products
      (otherwise `... -m app.nvd load-snapshot`).
- [ ] `cd extension; npm run build`, then load `extension\dist` in `chrome://extensions` (Developer mode) and pin the icon.
- [ ] `powershell -ExecutionPolicy Bypass -File .\scripts\demo_prep.ps1` prints READY and a pairing token.
- [ ] Paste the token in the panel's Settings; the pill turns green (Connected).
- [ ] Scope tab: add `localhost`; Chrome asks for access to that site; accept.
- [ ] Open `http://localhost:8081/` once and check that cards appear. Decisions persist in the database, so
      during the demo approve and reject cards you have not decided yet (or start from a fresh `DATABASE_URL`).
- [ ] Close other tabs, set the panel to the theme that projects well, zoom the browser to 110%.
- [ ] Have `docs\RESULTS.md` and `docs\CLAIMS_VS_EVIDENCE.md` open in an editor tab.
- [ ] Airplane-mode test: the demo needs **no** network. If it works offline it works anywhere.

## Script

| Time | Do | Say |
|------|----|-----|
| 0:00 | Show the panel header. | "ThreatDrishtiAI looks at pages I browse, finds software versions that NVD lists as vulnerable, and shows them as cards that a person approves. It is passive and read-only: it never sends anything to the site." Point at the three pills. |
| 0:30 | Scope tab: show `localhost` in the list and the green "browser access granted" chip. Try adding `*.com` and `10.0.0.0/8`; show the refusals. | "Nothing is captured unless I put the domain in scope, and Chrome only gives the extension access to that domain. A TLD-only wildcard or an IP range is refused here, and the backend checks again: it is the authority." |
| 1:15 | Open `http://localhost:8081/` in a tab. Switch to **Live**. | "This page answers like an old Apache 2.4.49. The extension reads the response headers and script URLs. Cookie values and query tokens are removed in the browser before anything is sent." |
| 1:45 | Watch the stream: thoughts, tool calls, results; point at the confidence meter and the rounds counter. | "The agent has four read-only tools and at most five rounds. Confidence is computed from evidence by code, never asked from the model. It stops when every hypothesis is resolved." |
| 2:30 | **Review** tab: show severity groups, "Show N more", open one card. | "A version can match many CVEs, so cards are grouped by severity and I see the top five by CVSS first. Each card shows the rule that fired, which version bounds were satisfied, and when the NVD data was loaded. A match means 'this version is in an affected range', not 'exploitable'." |
| 3:15 | Approve one card, reject another. | "Nothing is reported until I decide. Approve and reject only change a database row and the audit log." |
| 3:45 | Click **Export approved -> Markdown**; open the file. | "Only approved findings are exported, in an ISO 29147-style layout, with a disclaimer that nothing was verified or exploited." |
| 4:15 | Press the **KILL SWITCH**; show HALTED; reload the extension; show it is still halted; press Re-arm. | "It closes the connection, removes the capture listeners and clears live data. It stays halted across restarts until I re-arm." |
| 5:00 | Switch to `RESULTS.md`: scores, hallucination table, adversarial table, "What was not measured". | "On the benchmark targets the gate showed no CVE id that is not in NVD, and the worst-case adversarial cases were all handled. These are pipeline results from a scripted model on synthetic fixtures, stamped as such. What I have **not** measured: a live model, real containers, real Chrome beyond this demo, human agreement." |
| 6:00 | Open `CLAIMS_VS_EVIDENCE.md`. | "Every claim has a status. Where I have no evidence it says NOT MEASURED YET, and the claims I cannot support are marked." |
| 6:30 | Questions. | |

## If something fails (fallbacks)

| Problem | Fallback |
|---------|----------|
| No network | The demo is offline. Nothing changes. |
| Gemini slow or down | The default demo uses the mock model and never calls Gemini. Do **not** switch to Gemini during a demo. |
| Extension will not load or connect | `cd extension; npm run preview`, open `http://localhost:5179/`: the real panel with fake data (say that it is fake). |
| Backend problem | `cd backend; ..\.venv\Scripts\python.exe -m app.agent.run --target T1 --provider mock --verbose` prints the same run in the terminal, from fixtures. |
| A page does not trigger | Check the Scope chip is green and reload the page; look at the status pill (HALTED? Not paired?). |
| Docker | Not used in the demo. Say the Docker targets are written but were not run. |

## Questions you may get, and honest answers

- **Does it find real vulnerabilities?** It finds CVEs that NVD lists for a version it observed. That is "affected
  version range", not "exploitable". Back-ported patches and configuration can make a match a false positive, which
  is why a human approves every card.
- **Why not just ask an LLM?** The baseline (ask the model with no tools and no gate) needs a live model and was
  **not measured**. By design the model cannot add a CVE: ids must pass the matcher against local NVD data.
- **How do you know the ground truth is right?** It is NVD's own statement, derived by an independent oracle from the
  raw snapshot. I have not compared a sample with nvd.nist.gov by hand yet. Shared data source means it checks my
  code, not NVD.
- **Your results come from a mock model.** Yes, and they are stamped that way. The findings are decided by the matcher
  and the gate, so they would not change with the model, but rounds, tool calls and latency would. A live run is a
  command away (`--provider gemini --allow-live-llm`) and has not been done.
- **Is this an attack tool?** No. The tool whitelist is four read-only tools, the backend only talks to NVD, crt.sh,
  Shodan/Censys, and the model API, never to a target; tests enforce this. The extension only observes.
- **What if the page contains prompt injection?** Page text is sanitised, scanned and fenced; more importantly, a
  model that obeys it still cannot call a non-whitelisted tool, reach out of scope or add a CVE. The adversarial suite
  uses a model that always obeys; see the table in `RESULTS.md`.
- **Why 5 rounds and 0.80?** Design limits chosen to bound cost and to make "identified + versioned + matched" the
  stopping point; they are documented in SPEC section 6, not tuned on data.
- **What about single-page apps, iframes, other browsers?** Not captured (full page loads of the main frame only);
  Chrome only.
- **What does the confidence number mean?** A weighted checklist of evidence indicators, not a probability.
- **Where could it be wrong?** Distribution-specific CVEs (conditional matches), versions hidden by the server,
  fixtures that are synthetic, NVD data that changes over time. All are listed in the README limitations.

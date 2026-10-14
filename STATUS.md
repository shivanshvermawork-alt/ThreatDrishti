# STATUS - end of the Items 1-4 run

Written 2026-10-14. Local commits on `main` since Phase 7 (nothing pushed, git config untouched):

```
abe7974 Item 4: wizard, easy pairing, start script, visual polish, simple view
41336e4 Item 4 (part 1): one-time pairing codes
316771c Item 3: grounded vs unguarded comparison
f389f4f Item 2: lint fix
f7656a1 Item 2: KEV and EPSS risk ranking
668d408 Item 1: fixed-in guidance and version range bar
```

I never read `.env` or `.api_token` and never called Gemini. Benchmark numbers live only in `docs/RESULTS.md` and
`evaluation/results/`; this file quotes none.

## 1. Done, per item

- **Item 1 - fixed-in and version bar.** `grounding/fixed_in.py` derives "fixed in X or later" (matched `versionEndExcluding`),
  "no fixed version stated in NVD; at least newer than X" (end-including or exact), or "unknown" (open-ended/nothing), from the
  matched rule only, plus a backport caveat. Stored in the finding, sent in `review_card`, exported (Markdown and JSON). The
  card draws a text-labelled version-vs-range bar (exact, open-ended, several ranges). Tests prove it cannot change the CVE set.
- **Item 2 - KEV and EPSS.** `kev`/`epss`/`risk_sync_state` tables, `python -m app.nvd sync-risk [--save-snapshot]` and
  `load-risk-snapshot`, clients through the egress guard (hosts `www.cisa.gov`, `api.first.org`, added to the allowlist and the
  safety tests). Enrichment after the gate with "no data" / "not in KEV as of <date>" wording, display order KEV > EPSS > CVSS, Top
  risks strip, badges, tooltips, sort control (risk default, CVSS, newest), export fields. The CVE set is proven identical with and
  without risk data.
- **Item 3 - comparison.** `run_benchmark.py --compare [--repeat N] --provider gemini --allow-live-llm` runs the unguarded arm (the
  Phase 6 baseline, not a copy) and the grounded pipeline on the same telemetry, classifies fabricated / inapplicable / applicable,
  reports rates, recall, latency, tokens with mean and spread. Mock output is stamped and arm A is "not measured". Figure
  `fig_comparison.png`, `table_comparison`, placeholders, claims rows, report notes, `GET /api/comparison` and a "Why grounding
  matters" card in the panel (reads the committed file; no typed numbers).
- **Item 4 - usability.** One-time pairing codes (console, loopback-only `/pair`, 5-minute expiry, single use, rate limit, lockout,
  hashed device tokens; static token kept as "Advanced"), `start.ps1`/`stop.ps1` (port-in-use detection, friendly messages),
  Getting-started wizard, Simple vs Detailed view built from stored fields, summary strip, severity icon+text+colour, skeletons,
  empty/error states, reduced-motion support, toolbar badge (pending count, distinct HALTED), keyboard shortcuts, Help tab with a
  live read-only Safety list. SPEC section 13, README, claims (C24-C27) updated.

## 2. Test results (last full run: `scripts\verify_all.ps1`, TOTAL PASS, 8 of 8 steps)

| Check | Result |
|-------|--------|
| pytest | 1289 passed, 3 skipped |
| ruff check / format --check | clean / clean |
| extension build and typecheck | OK |
| extension tests | 155 passed |
| mock benchmark run + report generator | OK (temp folder) |

Skips: 2 in `golden/` (the integer oracle only handles numeric versions, so OpenSSL `1.0.1f` is skipped on purpose); 1 Docker test
(Docker Desktop cannot start here; it runs once Docker is up). Also checked by hand: `start.ps1`/`stop.ps1` on a spare port with an
isolated database (start, already-running, port-in-use, stop), and the real CISA/FIRST response formats into a scratch database.

## 3. Decisions I made (also in `docs/SPEC.md` section 13)

- **Fix guidance**: with several matched rules the highest ceiling wins; an open-ended rule makes it `unknown`; at a tie an inclusive
  bound beats an exclusive one. Stored in the evidence JSON (no schema change); explanation failure falls back to `unknown`.
- **EPSS** via `api.first.org` for only the CVEs in the local table (not the daily CSV: fewer bytes, one host). KEV replaced as a whole
  per sync. Risk is stored with the finding at creation and shown with its as-of date; a later sync does not rewrite old cards.
- **Egress bug found and fixed**: the guard rebuilt responses keeping `Content-Encoding`, so gzip bodies were decoded twice (the real
  CISA response exposed it). Regression test added.
- **Comparison**: `--compare` replaces the separate baseline call; arm B's "inapplicable" is every surfaced CVE the oracle did not
  confirm (strict, includes unverifiable); the summary is also written to `evaluation/results/comparison-latest.json`.
- **Pairing**: two more public routes (`/pair`, `/api/pair/redeem`), each with its own guard; the code is exchanged for a device
  token (not the static token) so the long secret never travels; device tokens expire after 30 days; no revocation UI yet.
- **UI**: header pills moved to the Help tab (the summary strip replaced them); two theme tokens darkened to pass the new WCAG test;
  Simple is the default view; approve/reject shortcuts act only on a keyboard-focused card.
- **Lint**: `E501` is not enforced under `evaluation/` and in two test files; `F811` ignored in `test_fixed_in.py`/`test_risk.py`
  (fixtures imported from another test module).
- New dependencies: `matplotlib` (earlier), `pyyaml`; `@types/node` (earlier). No new extension permission.

## 4. Not verified

- **Real Chrome**: nothing here was run as a loaded extension (service worker badge, `chrome.permissions`, the pairing fetch with
  the real extension Origin, keyboard focus). The panel was viewed in the in-app browser with a fake `chrome` API.
- **Real KEV/EPSS data in your app**: only a scratch-database read of the live formats was done; `sync-risk` has not been run against
  your database, so no card in your DB has real risk data yet.
- **Live Gemini**: the unguarded arm and the whole comparison are untested against a real model; committed comparison data is a mock
  pipeline test. **Docker** targets: still never started, image tags unverified. NVD data vs nvd.nist.gov: not compared by hand.
- `demo_prep.ps1` was not executed; `start.ps1` was tested only with `-Port 8765`, not on 8000 with your real database.
- A dev server (`extension\dev\preview-server.mjs`) may still be running; close it if so.

## 5. Commands to run next (PowerShell, repository root, in order)

```powershell
cd C:\Users\shiva\OneDrive\Desktop\ThreatDrishtiAI
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
powershell -ExecutionPolicy Bypass -File .\scripts\verify_all.ps1
```

```powershell
# risk data (needs network once), then offline copies are saved in data\risk_snapshot\
cd backend
..\.venv\Scripts\python.exe -m app.nvd sync-risk --save-snapshot
..\.venv\Scripts\python.exe -m app.nvd load-risk-snapshot      # later, offline
cd ..
```

```powershell
cd extension; npm run build; cd ..
powershell -ExecutionPolicy Bypass -File .\start.ps1           # prints the pairing code
# ... use the extension ...
powershell -ExecutionPolicy Bypass -File .\stop.ps1
```

```powershell
# YOU run this (calls the live API): the grounded vs unguarded comparison, three runs per target
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --compare --repeat 3 --provider gemini --allow-live-llm
.\.venv\Scripts\python.exe evaluation\run_benchmark.py docs
.\.venv\Scripts\python.exe -m evaluation.report evaluation\results\gemini-gemini    # path printed by the run
```

## 6. Manual Chrome test checklist (new features)

1. Run `start.ps1`. Load `extension\dist`. Open the panel: the **Getting started** card shows step 1 (Connect).
2. Type a **wrong** code five times: errors say what is wrong, then "locked for a few minutes"; even the right code is refused. Wait
   (or restart the backend) and open `http://localhost:8000/pair` for a new code.
3. Type the right code: steps advance; the pill turns green. Re-using the code gives "already used". Open `/pair` from another site's
   console (`fetch`): it must be blocked.
4. Add a site in step 2 (Chrome asks for that site only); `*.com` is refused with a plain message.
5. Open the site; watch Live. Toggle **Simple/Detailed**: Simple shows plain text and Fix, Detailed shows rule, bounds, evidence and
   the agent's thoughts. The choice survives closing the panel.
6. Review tab: **Actively exploited (CISA KEV)** badge and EPSS meter (after `sync-risk`); Top risks strip; sort by risk/CVSS/newest;
   the **version-vs-range bar** with labels; "Fix: ..." line and the backport caveat.
7. Keyboard: `j`/`k` move, `a` approve, `r` reject (only on a focused card), `?` opens Help. The Help tab shows the Safety list.
8. Toolbar icon: shows the pending count; after pressing the kill switch it shows `OFF`; after re-arming the count returns.
9. Approve one finding, export Markdown and JSON: fixed-in, affected range, backport caveat, KEV and EPSS fields present.
10. Kill switch: HALTED banner, stays halted after reloading the extension, Re-arm works; no capture while halted.

## 7. Known issues

- Distribution-specific CVEs can still surface as conditional matches (flagged on the card).
- Risk data is as of the finding's creation; restoring old findings does not refresh it.
- Device tokens cannot yet be revoked from the UI (delete rows from `device_token` or wait 30 days).
- Only full main-frame page loads are captured; Chrome only.
- The version bar is schematic (not to scale) and positions the observed version only for numeric versions.
- The comparison card shows "not measured" for the unguarded arm until a live run is committed.
- Windows prints LF/CRLF warnings (no `.gitattributes`); the `golden` tests need the NVD snapshot or they skip.

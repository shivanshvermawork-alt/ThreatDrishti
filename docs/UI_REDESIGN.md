# Side panel redesign

The panel was rebuilt as six single-column screens: Connect, Add a site, Checking, Report, one program, Settings.
The logic modules (connection, store reducer, API client, kill switch, scope rules, risk, plain-language text) are the same ones that were there before. Only the screens on top of them changed.

## What each control really does

| On screen | What it does |
|---|---|
| Connect | Redeems the one-time code from the app (`pairWithCode`). Same pairing flow as before. |
| Allow and check now | Adds the domain to scope: Chrome access request first, then the backend scope list. Then reloads the active tab so the page is captured again. |
| Check again | Reloads the active tab. The service worker captures it if the site is in scope. No new permission is needed for this. |
| Stop checking | Presses the kill switch. Checking stays off until it is turned on in Settings. |
| Checking switch (Settings) | Kill switch on and off. The state persists across restarts. |
| Stop everything and clear this panel | Kill switch, then clears what the panel shows. It does **not** delete reports on the backend (there is no delete endpoint). Saved reports return when checking is on again. |
| Keep in report / Not relevant | Approve / reject on the review card. "Not relevant" removes the flaw from the report counts. |
| Simple / Technical | Same preference as before. Technical adds the AI step log, grounding comparison, CVSS, EPSS, matched rule and evidence. |
| Save report as PDF | `window.print()` with a print stylesheet that shows only the report. Choose "Save as PDF" in Chrome's print dialog. |
| Copy summary | Plain text to the clipboard. It states how many flaws no person has reviewed yet. |

## Rules the report uses (tested in `tests/report.test.ts`)

- **Fix now** = the flaw is in CISA's Known Exploited Vulnerabilities catalog.
- **Fix soon** = not listed, but critical or high severity, or EPSS percentile at least 0.90.
- **Low risk** = everything else. Low risk does not mean safe.
- Missing KEV or EPSS data never lowers a high-severity flaw.
- Program verdict: Update now (any "fix now" flaw), Update (any other flaw), No action (no flaws matched, or the version is hidden).
- "Safe from" is the highest fixed version across the flaws that state one, compared as dotted numbers. If a flaw states no fix, the screen says "fixes N of M" and not "fixes all". If versions can't be compared, it says Unknown.
- Flaw titles are the NVD description's first sentence. Nothing is rewritten by a model.

## Tampering tile

The backend now sends `injection_flags` (the injection scanner's hit count for the page) in the finished `agent_status` message. The tile shows only when that number is present:

- 0: "Tampering check passed. No hidden instructions aimed at the AI were detected." It does not say the page is clean.
- more than 0: the count, plus "treated as page content, not as commands".
- `guard_removals` above 0 (the output guard removed sentences from the AI's notes): an amber tile, even when the scanner found nothing. It says how many sentences were removed.
- the completeness check failed: a red tile that says the report may be missing flaws.

The scanner is a heuristic. The red-team results (`docs/REDTEAM_RESULTS.md`) show it flags only part of the attack corpus, which is why the wording is "detected" and the tile names the safeguards that do not depend on it (read-only tools, every flaw matched by code against NVD).

## Differences from the first mock-up

- The "Also check its subdomains" checkbox was dropped. In this project a plain domain rule already covers its subdomains, so the checkbox would have done nothing. The screen says so in a line of text.
- The Add a site screen asks for the address. The extension has no `tabs` permission and the manifest test forbids adding one, so it cannot read the current tab's URL.
- The scanning screen has no time estimate, because the backend doesn't give one. It shows "Step N of 4" from what has actually arrived.
- "Delete reports" became "clear this panel" (see the table).
- Light theme only. The earlier dark theme was removed along with the tabs.
- Archivo is bundled as a local font file (SIL Open Font License, shipped as `fonts/Archivo-OFL.txt`). The extension cannot load remote fonts.

## Not tested in real Chrome

Checked in headless Chrome against `dev/stub.js` (scripted fake backend, `npm run build && node dev/preview-server.mjs`): all six screens at 400px and 320px, pairing, deciding a flaw, Technical mode, the print layout. Not checked: the real side panel, Chrome's print-to-PDF dialog from inside the side panel, `chrome.tabs.reload` on a real tab, and the permission prompt. Try those once on your machine.

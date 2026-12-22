# Demo script for the new side panel (about 6 minutes)

This replaces the tab-by-tab walkthrough in `DEMO.md` for the redesigned panel. The setup checklist in
`DEMO.md` still applies. Quote only numbers from `CLAIMS_VS_EVIDENCE.md`. Say that the default demo uses the
offline mock model, which shows the pipeline and not how a language model behaves.

Before you record, run the panel once in real Chrome (the redesign was only checked in headless Chrome):
side panel opens, pairing works, "Check again" reloads the tab, "Save as PDF" prints. Fix or note anything
that fails.

| Time | Do | Say |
|------|----|-----|
| 0:00 | Open the panel on a page in scope. | "It tells a site owner what software their site runs and what to update first. It only watches what my browser already loaded." |
| 0:30 | Show the report: verdict, the program with the most flaws, "update to at least X". | "Each program gets one verdict. 'Update now' means a flaw is on the CISA known-exploited list. 'Low' does not mean safe." |
| 1:30 | Open one program, then one flaw. Press "Keep in report" on one and "Not relevant" on another. | "A person decides. Nothing becomes a finding without a CVE match from code that compares version ranges." |
| 2:30 | Point at the tampering tile. | "The page is untrusted text. The tile says how many injection attempts were detected. It never says 'clean', because my scanner catches only about a third of my test attacks." |
| 3:15 | Switch to `docs/REDTEAM_RESULTS.md`. Show tables 1.2 and 1.3. | "I built an attack corpus of 200 payloads. If a model obeyed all of them, code stopped every tool, scope and made-up-CVE attack. Attacks on the text the reviewer reads got through, so I added an output guard: 300 of 300 became 6 of 300. Then I tested disguises. A paraphrase or base64 still passes, because the guard has no sense of meaning. That is the open problem, and a real model is still untested." |
| 4:30 | Open `CLAIMS_VS_EVIDENCE.md`, scroll to the NOT MEASURED rows. | "These are the things I have not measured yet, each with the command that measures it." |
| 5:30 | Press "Stop checking". | "One button halts everything, and the backend refuses new work." |

Interview answer to "how will normal users run this": the Docker one-liner or the Windows installer starts the
backend, and the panel asks for a short code once. Both packages are written but have not been built on a clean
machine yet; say so if asked.

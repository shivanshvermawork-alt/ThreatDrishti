# Resume 6: what you may write

Rule: a bullet may use only numbers that appear in `CLAIMS_VS_EVIDENCE.md` as MEASURED, or that you have
measured yourself since. Fill the blanks only with real results.

## Project entry (ThreatDrishtiAI)

Suggested bullets, all true today:

- Built a Chrome (Manifest V3) extension and FastAPI service that finds vulnerable website software from passive
  browser telemetry, with every CVE matched by code against a local NVD mirror (no model-invented CVE ids:
  0 of 179 surfaced on synthetic fixtures).
- Designed an AI-safety layer for an agent that reads attacker-controlled pages: 4 read-only tools, scope
  validation and a CVE gate. In a red-team harness of 200 attack payloads, 0 of 225 tool, scope and
  made-up-CVE attacks had an effect when a scripted model obeyed every one.
- Added a deterministic output guard for the AI's notes: against a scripted worst-case model, text-channel
  attacks that reached the reviewer fell from 300 of 300 to 6 of 300. Measured what it cannot stop
  (paraphrase, base64, rot13) and published it with a claims-versus-evidence table that CI keeps in sync.

Add after you run them (leave out until then):

- Live-model red-team result: `____` of 200 payloads obeyed by `<model>`.
- Head-to-head on `__` real sites: component detection F1 `__` vs `__` for a Wappalyzer-format baseline.
- LLM-on vs LLM-off: `__` more confirmed findings, `__` false positives.

## Do not write

- "Prevents prompt injection" or "100% safe": the guard misses paraphrase and encodings, and no real model has been tested.
- "Beats Wappalyzer": not measured.
- Any number from the earlier resume update that is not in the claims table. The DukanDarpan figures were
  placeholders; make them true or delete them.
- TerraViz3D as your own project: it is Anmol Diwan's.

## Needed from you

CGPA, and your real figures for the other projects.

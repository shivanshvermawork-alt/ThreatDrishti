"""Trim Retire.js's jsrepository.json to what URL-based detection needs.

    python scripts/build_retire_data.py path/to/jsrepository.json

Source: https://github.com/RetireJS/retire.js (Apache-2.0). The output keeps only the ``uri``
and ``filename`` extractors (the only ones that work on a script URL; file-content and hash
extractors need the script body, which the extension does not capture) and, per library, each
advisory's affected range, severity, CVE ids and one-line summary. Run it again to refresh the data.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

OUT = (
    Path(__file__).resolve().parents[1]
    / "backend"
    / "app"
    / "tools"
    / "data"
    / "retire_js_lite.json"
)
MARK = "\u00a7\u00a7version\u00a7\u00a7"
MAX_SUMMARY = 240


def trim(repo: dict) -> dict:
    libraries: dict[str, dict] = {}
    for name, entry in repo.items():
        if not isinstance(entry, dict) or name == "retire-example":
            continue
        extractors = entry.get("extractors", {})
        patterns = [
            p
            for kind in ("uri", "filename")
            for p in extractors.get(kind, [])
            if isinstance(p, str) and MARK in p
        ]
        advisories = []
        for vuln in entry.get("vulnerabilities", []):
            ids = vuln.get("identifiers", {})
            advisories.append(
                {
                    "atOrAbove": vuln.get("atOrAbove"),
                    "below": vuln.get("below"),
                    "severity": vuln.get("severity", "unknown"),
                    "cve": [c for c in ids.get("CVE", []) if re.fullmatch(r"CVE-\d{4}-\d{4,7}", c)],
                    "ghsa": ids.get("githubID"),
                    "summary": (ids.get("summary") or ids.get("issue") or "")[:MAX_SUMMARY],
                }
            )
        if patterns and advisories:
            libraries[name] = {
                "npm": entry.get("npmname"),
                "patterns": patterns,
                "advisories": advisories,
            }
    return {
        "format": 1,
        "source": "https://github.com/RetireJS/retire.js (Apache-2.0), jsrepository.json",
        "note": "Only uri and filename extractors are kept (script URLs only).",
        "libraries": libraries,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    data = trim(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    n = len(data["libraries"])
    adv = sum(len(v["advisories"]) for v in data["libraries"].values())
    print(f"wrote {OUT} ({n} libraries, {adv} advisories)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

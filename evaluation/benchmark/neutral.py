"""Neutral recon fixtures for targets that have no crt.sh / exposure data (T6, real sites).

The agent's recon tools read ``<fixtures>/<name>/{meta,crtsh,exposure}.json`` in fixture mode. For a
target where nothing was looked up in any third-party index these files say exactly that: no
certificates, no exposure record. They are labelled synthetic ("neutral: no third-party data was
consulted") and carry no information that could change a CVE verdict (verdicts come only from the
CPE matcher over the observed product and version).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

NOTE = (
    "neutral placeholder: no third-party index (crt.sh, InternetDB) was consulted for this target. "
    "It exists only so the recon tools have a file to read; it contains no data."
)


def _wrap(key: str, data: Any) -> dict[str, Any]:
    return {"_fixture": {"synthetic": True, "note": NOTE}, key: data}


def write(directory: Path, name: str, host: str, ip: str = "127.0.0.1") -> Path:
    """Create ``directory/<name>/`` with empty meta, crtsh and exposure files; returns the folder."""
    folder = directory / name
    folder.mkdir(parents=True, exist_ok=True)
    meta = {
        "id": name,
        "name": f"{name} (no third-party data)",
        "host": host,
        "ip": ip,
        "crtsh_domain": host,
        "scope": {"allowed_domains": [host], "allowed_cidrs": []},
        "expected_technologies": [],
    }
    files = {
        "meta.json": _wrap("meta", meta),
        "crtsh.json": _wrap("response", []),
        "exposure.json": _wrap(
            "response",
            {"cpes": [], "hostnames": [], "ip": ip, "ports": [], "tags": [], "vulns": []},
        ),
    }
    for filename, document in files.items():
        (folder / filename).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return folder

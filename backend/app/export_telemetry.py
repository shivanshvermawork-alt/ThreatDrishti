"""Export the telemetry the extension captured (from the local database) for the real-site run.

    python -m app.export_telemetry [--out DIR] [--host HOST ...] [--database-url URL]

Reads only the append-only audit log (``telemetry_received`` rows, which hold the already redacted
payload: allow-listed headers, script URLs without query tokens, cookie NAMES, markers) and writes
one file per host, ``<out>/<host>/telemetry.json``, in the extension's telemetry format with a label
that says where it came from. Nothing is sent anywhere and nothing is contacted: this module only
reads the database and writes files. When a host was captured more than once, the latest capture is
exported.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.config import REPO_ROOT, get_settings
from app.db import create_db_engine
from app.models import AuditLog

DEFAULT_OUT = REPO_ROOT / "evaluation" / "real-telemetry"
ACTION = "telemetry_received"
_SAFE_HOST = re.compile(r"^[A-Za-z0-9._\-\[\]:]{1,255}$")


def host_of(url: str) -> str | None:
    host = (urlsplit(url).hostname or "").lower()
    return host if host and _SAFE_HOST.match(host) else None


def latest_by_host(engine: Engine) -> dict[str, tuple[int, dict[str, Any], datetime]]:
    """host -> (audit id, redacted telemetry payload, time) of the most recent capture."""
    latest: dict[str, tuple[int, dict[str, Any], datetime]] = {}
    with Session(engine) as session:
        rows = session.execute(
            select(AuditLog).where(AuditLog.action == ACTION).order_by(AuditLog.id)  # type: ignore[arg-type]
        ).scalars()
        for row in rows:
            payload = (row.detail or {}).get("telemetry")
            if not isinstance(payload, dict) or row.id is None:
                continue
            host = host_of(str(payload.get("url", "")))
            if host:
                latest[host] = (row.id, payload, row.timestamp)
    return latest


def export_telemetry(
    engine: Engine,
    out_dir: Path,
    hosts: Sequence[str] = (),
    *,
    now: datetime | None = None,
) -> list[Path]:
    """Write ``<out_dir>/<host>/telemetry.json`` for each captured host (or only ``hosts``)."""
    today = (now or datetime.now(UTC)).date().isoformat()
    wanted = {h.lower() for h in hosts}
    written: list[Path] = []
    for host, (audit_id, payload, when) in sorted(latest_by_host(engine).items()):
        if wanted and host not in wanted:
            continue
        document = {
            "_fixture": {
                "synthetic": False,
                "label": (
                    f"captured by the extension in the user's own browser, exported from the local "
                    f"database on {today} (audit log row {audit_id}, captured {when.isoformat()}); "
                    "already redacted by the extension and the backend"
                ),
                "source": "extension (audit_log telemetry_received)",
                "audit_id": audit_id,
                "exported_on": today,
            },
            "payload": payload,
        }
        target = out_dir / host.replace(":", "_").strip("[]") / "telemetry.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        written.append(target)
    return written


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.export_telemetry", description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output folder")
    parser.add_argument("--host", action="append", default=[], help="only this host (repeatable)")
    parser.add_argument("--database-url", default=None, help="default: the DATABASE_URL setting")
    args = parser.parse_args(argv)
    engine = create_db_engine(args.database_url or get_settings().database_url)
    written = export_telemetry(engine, args.out, args.host)
    if not written:
        print(
            "no captured telemetry found (browse a site that is in scope with the extension first)"
        )
        return 1
    for path in written:
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""One-click launcher: start the ThreatDrishtiAI backend as a normal desktop program.

    python packaging/launcher.py [--port 8000] [--no-browser]

What it does, in order:

1. picks a per-user data folder (Windows: %LOCALAPPDATA%\\ThreatDrishti; macOS: Application
   Support; Linux: $XDG_DATA_HOME/threatdrishti) and keeps the database and tokens there;
2. on first start loads the bundled offline NVD and KEV/EPSS snapshots (no network);
3. if a ThreatDrishtiAI backend already answers on the port, it only opens the pairing page;
4. otherwise starts the backend on 127.0.0.1 only, and opens http://localhost:<port>/pair so the
   one-time code is on screen.

It reads no .env. LLM settings (``LLM_PROVIDER``, ``GEMINI_API_KEY`` ...) come from the environment
as usual. The signing secret for session tokens is created once and kept in the data folder.
The packaged build (PyInstaller) runs this file.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

APP_NAME = "ThreatDrishti"
MARKER = ".snapshots_loaded"


def data_dir() -> Path:
    if sys.platform.startswith("win"):
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        path = base / APP_NAME
    elif sys.platform == "darwin":
        path = Path.home() / "Library" / "Application Support" / APP_NAME
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        path = base / APP_NAME.lower()
    path.mkdir(parents=True, exist_ok=True)
    return path


def backend_dir() -> Path:
    """Where the ``app`` package lives: the repo's backend folder, or inside the frozen bundle."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parents[1] / "backend"


def configure_environment(folder: Path) -> None:
    os.environ.setdefault("DATABASE_URL", f"sqlite:///{(folder / 'threat_drishti.db').as_posix()}")
    os.environ.setdefault("API_TOKEN_FILE", str(folder / ".api_token"))
    os.environ.setdefault("RECON_MODE", "fixture")
    if not os.environ.get("JWT_SECRET"):
        secret_file = folder / ".jwt_secret"
        if not secret_file.exists():
            secret_file.write_text(secrets.token_urlsafe(48), encoding="utf-8")
            with contextlib.suppress(OSError):
                secret_file.chmod(0o600)
        os.environ["JWT_SECRET"] = secret_file.read_text(encoding="utf-8").strip()


def ensure_log(folder: Path) -> None:
    """A windowed build has no console: send output to a log file, never to a closed stream."""
    if sys.stdout is None or sys.stderr is None or getattr(sys, "frozen", False):
        log = open(folder / "backend.log", "a", buffering=1, encoding="utf-8")  # noqa: SIM115
        sys.stdout = sys.stderr = log


def health(port: int, timeout: float = 1.5) -> dict | None:
    # No proxy for a loopback check: a system proxy would answer for (or block) 127.0.0.1.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/health", timeout=timeout) as response:
            data = json.loads(response.read())
        return data if isinstance(data, dict) and data.get("protocol_version") else None
    except (OSError, ValueError):
        return None


def load_snapshots_once(folder: Path) -> None:
    database = folder / "threat_drishti.db"
    marker = folder / MARKER
    if not database.exists() and marker.exists():
        marker.unlink()
    if marker.exists():
        return
    from app.nvd import cli
    from app.nvd.snapshot import DEFAULT_SNAPSHOT_DIR
    from app.risk.store import DEFAULT_RISK_DIR

    print("First start: loading the bundled offline NVD and KEV/EPSS data ...", flush=True)
    code = cli.main(["load-snapshot", "--snapshot-dir", str(DEFAULT_SNAPSHOT_DIR)])
    if code not in (0, None):
        raise SystemExit(f"loading the NVD snapshot failed (exit {code}); see backend.log")
    with contextlib.suppress(Exception):  # KEV/EPSS only improve ranking
        cli.main(["load-risk-snapshot", "--snapshot-dir", str(DEFAULT_RISK_DIR)])
    marker.write_text("ok\n", encoding="utf-8")


def open_pair_page_when_ready(port: int) -> None:
    for _ in range(120):
        if health(port):
            webbrowser.open(f"http://localhost:{port}/pair")
            return
        time.sleep(0.5)


def self_check() -> int:
    """Prove the bundle is whole: rules, Retire.js data, tool whitelist and NVD mirror all load."""
    from sqlalchemy import text

    from app.db import create_db_engine, init_db
    from app.recon import fingerprint, retire_js
    from app.tools.registry import get_registry

    found = fingerprint.detect(
        {"server": "Apache/2.4.49 (Unix)"}, ["/js/jquery-3.4.1.min.js"], [], []
    )
    libs = retire_js.detect_js_libraries(["https://code.jquery.com/jquery-3.4.1.min.js"])
    engine = create_db_engine(os.environ["DATABASE_URL"])
    init_db(engine)
    with engine.connect() as conn:
        cves = conn.execute(text("select count(*) from cve")).scalar()
    report = {
        "fingerprint": [(d.tech.id, d.version) for d in found],
        "retire_js": [(d.library, d.version, len(d.cves)) for d in libs],
        "tools": sorted(t.name for t in get_registry().specs()),
        "cve_rows": cves,
    }
    print(json.dumps(report, indent=1), flush=True)
    ok = bool(found) and bool(libs) and bool(cves)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--self-check", action="store_true", help="load everything, print, exit")
    args = parser.parse_args(argv)

    folder = data_dir()
    ensure_log(folder)
    configure_environment(folder)
    sys.path.insert(0, str(backend_dir()))

    if args.self_check:
        load_snapshots_once(folder)
        return self_check()

    if health(args.port):
        print(f"Already running on port {args.port}.", flush=True)
        if not args.no_browser:
            webbrowser.open(f"http://localhost:{args.port}/pair")
        return 0

    load_snapshots_once(folder)
    if not args.no_browser:
        threading.Thread(target=open_pair_page_when_ready, args=(args.port,), daemon=True).start()

    import uvicorn

    from app.main import app

    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="info", server_header=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

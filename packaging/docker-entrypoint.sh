#!/bin/sh
# Container start: load the bundled offline CVE data once, then run the backend.
# Never prints secrets. The one-time pairing code is printed by the backend itself (docker logs).
set -eu

APP_HOME="${APP_HOME:-/app}"
PORT="${PORT:-8000}"
cd "$APP_HOME/backend"

# `status` exits 0 and says "nothing synced yet" for an empty mirror (same check start.ps1 makes).
if python -m app.nvd status 2>&1 | grep -q "nothing synced yet"; then
    echo "First start: loading the bundled NVD and KEV/EPSS snapshots (offline, one time) ..."
    python -m app.nvd load-snapshot
    python -m app.nvd load-risk-snapshot || echo "warning: KEV/EPSS snapshot not loaded" >&2
fi

exec python -m uvicorn app.main:app --host 0.0.0.0 --port "$PORT" --no-server-header

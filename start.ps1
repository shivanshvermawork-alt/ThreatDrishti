<#
.SYNOPSIS
  Starts ThreatDrishtiAI's backend and tells you how to connect the extension.

.DESCRIPTION
  Checks the virtual environment and the local NVD data, looks for something already using the
  port, starts the backend in its own window, and prints the one-time pairing code and next steps.
  It never reads .env or .api_token. Stop it with .\stop.ps1.

.PARAMETER Port
  Backend port (default 8000). The extension's permissions and CSP are fixed to 8000; another port
  needs a manifest change.

.PARAMETER LoadNvd
  If the NVD database is empty and snapshots exist in data\nvd_snapshot, load them (offline).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\start.ps1
#>
param([int]$Port = 8000, [switch]$LoadNvd)

$ErrorActionPreference = "Stop"
$repo = $PSScriptRoot
$python = Join-Path $repo ".venv\Scripts\python.exe"
$pidFile = Join-Path $repo ".backend.pid"

function Say([string]$text, [string]$color = "Gray") { Write-Host $text -ForegroundColor $color }
function Fail([string]$problem, [string]$fix) {
    Say ""
    Say "Cannot start: $problem" "Red"
    Say "  What to do: $fix" "Yellow"
    exit 1
}

# 1. Python and the virtual environment
if (-not (Test-Path $python)) {
    Fail "the virtual environment is missing." "Run:  powershell -ExecutionPolicy Bypass -File .\setup.ps1"
}
$version = & $python --version 2>&1
Say "Python: $version" "DarkGray"

# 2. Local NVD data
Push-Location (Join-Path $repo "backend")
try {
    $status = & $python -m app.nvd status 2>&1 | Out-String
    $hasData = ($LASTEXITCODE -eq 0) -and ($status -notmatch "nothing synced yet")
    if (-not $hasData) {
        $snapshots = @(Get-ChildItem (Join-Path $repo "data\nvd_snapshot") -Filter "*.json" -ErrorAction SilentlyContinue)
        if ($LoadNvd -and $snapshots.Count -gt 0) {
            Say "Loading $($snapshots.Count) NVD snapshot file(s) (offline) ..." "Cyan"
            & $python -m app.nvd load-snapshot | Out-Null
        } elseif ($snapshots.Count -gt 0) {
            Say "No NVD data loaded yet, but snapshots exist. Run this once, then start again:" "Yellow"
            Say "  .\start.ps1 -LoadNvd" "Yellow"
            exit 1
        } else {
            Say "Warning: no local NVD data. Findings need it. To get it (needs an NVD key for speed):" "Yellow"
            Say "  cd backend; ..\.venv\Scripts\python.exe -m app.nvd sync --save-snapshot" "Yellow"
        }
    }
} finally { Pop-Location }

# 3. Is the port free? Is it already us?
$listener = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($listener) {
    $owner = Get-Process -Id $listener.OwningProcess -ErrorAction SilentlyContinue
    $ownerName = if ($owner) { $owner.ProcessName } else { "unknown" }
    $ours = $false
    try {
        $health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 2
        $ours = [bool]$health.protocol_version
    } catch { }
    if ($ours) {
        Say "ThreatDrishtiAI is already running on port $Port (process $ownerName, id $($listener.OwningProcess))." "Green"
    } else {
        Fail "port $Port is already in use by '$ownerName' (process id $($listener.OwningProcess))." (
            "Free it with:  Stop-Process -Id $($listener.OwningProcess)   (or close that program)`n" +
            "  Or use another port:  .\start.ps1 -Port 8001  (then set the backend URL in the panel's Settings; the manifest must allow it)")
    }
} else {
    # 4. Start the backend in its own window
    Say "Starting the backend on http://127.0.0.1:$Port ..." "Cyan"
    $proc = Start-Process -FilePath $python -WorkingDirectory $repo -PassThru -ArgumentList @(
        "-m", "uvicorn", "app.main:app", "--app-dir", "backend", "--host", "127.0.0.1", "--port", "$Port"
    )
    Set-Content -Path $pidFile -Value $proc.Id
}

# 5. Wait for it, then show the pairing code
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    try {
        $health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 2
        if ($health.status) { $ready = $true; break }
    } catch { Start-Sleep -Milliseconds 500 }
}
if (-not $ready) {
    Fail "the backend did not answer within 30 seconds." "Look at the backend window for the error message (a bad .env value is the usual cause)."
}
if ($health.status -ne "ok") { Say "Warning: the backend reports '$($health.status)' (database: $($health.database))." "Yellow" }

$code = $null
try {
    $page = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/pair" -UseBasicParsing -TimeoutSec 3
    if ($page.Content -match 'data-code="([A-Z0-9]+)"') { $code = $Matches[1] }
} catch { }

Say ""
Say "ThreatDrishtiAI is running  (model: $($health.llm_provider))" "Green"
if ($code) {
    Say ""
    Say "  PAIRING CODE:   $($code.Substring(0,4))-$($code.Substring(4))" "Yellow"
    Say "  (works once, expires in a few minutes; also shown at http://localhost:$Port/pair)" "DarkGray"
} else {
    Say "  Open http://localhost:$Port/pair for the pairing code (it may be locked after wrong tries)." "Yellow"
}
Say ""
Say "Next:"
Say "  1. Chrome -> chrome://extensions -> Developer mode -> Load unpacked -> extension\dist"
Say "     (build it first if the folder is missing:  cd extension; npm run build)"
Say "  2. Click the ThreatDrishtiAI icon and follow the setup steps; enter the code above."
Say "  3. Stop everything later with  .\stop.ps1"


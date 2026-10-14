<#
.SYNOPSIS
  One-time setup for ThreatDrishtiAI (Windows / PowerShell).

.DESCRIPTION
  1. Creates .venv and installs requirements.txt
  2. Runs npm install in .\extension
  3. Copies .env.example to .env ONLY if .env does not exist (never overwrites, never reads it)

  Safe to re-run. Run from the repository root:
    powershell -ExecutionPolicy Bypass -File .\setup.ps1
#>

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

function Write-Step([string]$Message) { Write-Host "`n==> $Message" -ForegroundColor Cyan }
function Assert-LastExit([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed with exit code $LASTEXITCODE" }
}

# --- Prerequisites -----------------------------------------------------------
Write-Step "Checking prerequisites"

$pythonExe = $null
$pythonArgs = @()
foreach ($candidate in @("py -3.11", "py -3.12", "py -3.13", "python")) {
    $parts = @($candidate.Split(" "))
    $exe = $parts[0]
    $extra = @()
    if ($parts.Count -gt 1) { $extra = @($parts[1..($parts.Count - 1)]) }
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
    $ver = & $exe @extra -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
    if ($LASTEXITCODE -eq 0 -and $ver) {
        $major, $minor = $ver.Trim().Split(".")
        if ([int]$major -eq 3 -and [int]$minor -ge 11) {
            $pythonExe = $exe
            $pythonArgs = $extra
            break
        }
    }
}
if (-not $pythonExe) { throw "Python 3.11 or newer was not found on PATH. Install it from python.org and re-run." }
Write-Host ("Python : " + (& $pythonExe @pythonArgs --version))

if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw "Node.js 18+ was not found on PATH." }
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw "npm was not found on PATH." }
$nodeMajor = [int]((node --version).TrimStart("v").Split(".")[0])
if ($nodeMajor -lt 18) { throw "Node 18+ is required (found $(node --version))." }
Write-Host ("Node   : " + (node --version))

# --- Python virtual environment ---------------------------------------------
Write-Step "Creating virtual environment (.venv)"
$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    & $pythonExe @pythonArgs -m venv .venv
    Assert-LastExit "venv creation"
} else {
    Write-Host ".venv already exists - reusing it."
}

Write-Step "Installing Python requirements"
& $venvPython -m pip install --upgrade pip --quiet
Assert-LastExit "pip upgrade"
& $venvPython -m pip install -r requirements.txt
Assert-LastExit "pip install"

# --- Extension dependencies --------------------------------------------------
Write-Step "Installing extension dependencies (npm install)"
Push-Location (Join-Path $PSScriptRoot "extension")
try {
    npm install
    Assert-LastExit "npm install"
} finally {
    Pop-Location
}

# --- .env --------------------------------------------------------------------
Write-Step "Preparing .env"
if (Test-Path ".env") {
    Write-Host ".env already exists - left untouched."
} else {
    Copy-Item ".env.example" ".env"
    Write-Host "Created .env from .env.example."
}

# --- Next steps --------------------------------------------------------------
Write-Host ""
Write-Host "Setup complete." -ForegroundColor Green
Write-Host @"

Next steps
  1. Open .env in VS Code and fill it in (JWT_SECRET is recommended; keys can wait):
       code .env
     Generate a JWT secret with:
       .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"

  2. Activate the virtual environment (this PowerShell window only):
       .\.venv\Scripts\Activate.ps1
     If activation is blocked:  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

  3. Run the tests:
       pytest
       ruff check .

  4. Start the backend (keep this window open):
       uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload

  5. Build the extension (new window):
       cd extension; npm run build

  6. In Chrome open chrome://extensions, enable Developer mode, click
     "Load unpacked" and choose the extension\dist folder.
     Click the ThreatDrishtiAI toolbar icon - the side panel should show "Connected".

Full details: README.md
"@

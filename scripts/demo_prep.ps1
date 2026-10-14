<#
.SYNOPSIS
  Prepares the demo: backend in fixture mode with the offline mock model, plus a loopback demo target.

.DESCRIPTION
  * Starts the backend on 127.0.0.1:8000 with LLM_PROVIDER=mock, RECON_MODE=fixture and
    RECON_FIXTURE_TARGET=T1 (set for the backend process only). No network is needed and Gemini is never
    called, so a network or API failure cannot break the demo.
  * Uses a throw-away pairing token generated here (or -Token). It never reads .env or .api_token.
  * Starts scripts\demo_target.py, a stand-in Apache 2.4.49 page on http://localhost:8081/ (loopback only).
  * Puts "localhost" in the project's scope so the page is in scope.
  * Prints what to do next. Close the two windows it opens when you are done.

.PARAMETER Token
  Pairing token to use (24+ characters). Default: a random one.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\demo_prep.ps1
#>
param([string]$Token = "")

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "No virtual environment: run setup.ps1 first." }

if ($Token.Length -lt 24) {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $Token = [Convert]::ToBase64String($bytes).Replace("+", "A").Replace("/", "B").Replace("=", "C")
}

# Environment for the child processes only (they inherit it); the files in the repo are untouched.
$env:LLM_PROVIDER = "mock"
$env:RECON_MODE = "fixture"
$env:RECON_FIXTURE_TARGET = "T1"
$env:AGENT_ENABLED = "true"
$env:API_TOKEN = $Token

Write-Host "Starting the backend (mock model, fixture recon) ..."
Start-Process -FilePath $python -WorkingDirectory $repo -ArgumentList @(
    "-m", "uvicorn", "app.main:app", "--app-dir", "backend", "--host", "127.0.0.1", "--port", "8000"
) | Out-Null

Write-Host "Starting the demo target on http://localhost:8081/ ..."
Start-Process -FilePath $python -WorkingDirectory $repo -ArgumentList @("scripts\demo_target.py") | Out-Null

$healthy = $false
for ($i = 0; $i -lt 40; $i++) {
    try {
        $health = Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -TimeoutSec 2
        if ($health.status -eq "ok") { $healthy = $true; break }
    } catch { Start-Sleep -Milliseconds 500 }
}
if (-not $healthy) { throw "The backend did not become healthy. Look at its window for the error." }

$headers = @{ Authorization = "Bearer $Token" }
$scope = '{"allowed_domains":["localhost"],"allowed_cidrs":["127.0.0.0/8"]}'
Invoke-RestMethod -Method Put -Uri "http://127.0.0.1:8000/api/projects/default/scope" `
    -Headers $headers -ContentType "application/json" -Body $scope | Out-Null

Write-Host ""
Write-Host "READY. Backend mode: $($health.llm_provider) model, fixture recon. Next:" -ForegroundColor Green
Write-Host "  1. chrome://extensions -> Load unpacked -> extension\dist   (run 'cd extension; npm run build' first if dist is missing)"
Write-Host "  2. Open the ThreatDrishtiAI panel -> Settings -> Advanced -> paste this token, Save and reconnect"
Write-Host "       $Token" -ForegroundColor Yellow
Write-Host "     (or use the pairing code shown in the backend window / at http://localhost:8000/pair)"
Write-Host "  3. Scope tab -> add 'localhost' (Chrome asks for access to that site only)"
Write-Host "  4. Open http://localhost:8081/ in a tab and watch the Live tab, then Review"
Write-Host "  5. Follow docs\DEMO.md"
Write-Host ""
Write-Host "No NVD data? Run:  cd backend; ..\.venv\Scripts\python.exe -m app.nvd load-snapshot"

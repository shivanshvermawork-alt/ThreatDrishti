<#
.SYNOPSIS
  Runs every check in order and prints one PASS/FAIL line per step plus a total.

.DESCRIPTION
  ruff, pytest, extension build, extension tests, a mock benchmark run and the report generator.
  The benchmark and report write to a temporary folder, so the committed results and docs are not
  touched. No network or live model is used. Exit code 0 only if every step passed.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\verify_all.ps1
#>
$ErrorActionPreference = "Continue"
$repo = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repo ".venv\Scripts\python.exe"
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ("threatdrishti-verify-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $temp | Out-Null

$results = New-Object System.Collections.ArrayList

function Invoke-Step {
    param([string]$Name, [scriptblock]$Action, [string]$WorkingDirectory = $repo)
    Write-Host ""
    Write-Host "=== $Name ===" -ForegroundColor Cyan
    Push-Location $WorkingDirectory
    $started = Get-Date
    $global:LASTEXITCODE = 0
    try { & $Action } catch { Write-Host $_.Exception.Message -ForegroundColor Red; $global:LASTEXITCODE = 1 }
    $code = $global:LASTEXITCODE
    Pop-Location
    $seconds = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
    [void]$results.Add([pscustomobject]@{ Name = $Name; Pass = ($code -eq 0); Seconds = $seconds })
}

if (-not (Test-Path $python)) { Write-Host "No virtual environment: run setup.ps1 first." -ForegroundColor Red; exit 2 }

Invoke-Step "ruff check" { & $python -m ruff check . }
Invoke-Step "ruff format --check" { & $python -m ruff format --check . }
Invoke-Step "pytest" { & $python -m pytest -q }
Invoke-Step "extension build" { npm run build } (Join-Path $repo "extension")
Invoke-Step "extension typecheck" { npm run typecheck } (Join-Path $repo "extension")
Invoke-Step "extension tests" { npm test } (Join-Path $repo "extension")
Invoke-Step "mock benchmark run" { & $python evaluation\run_benchmark.py --repeat 2 --out (Join-Path $temp "results\fixture-mock") }
Invoke-Step "report generator" { & $python -m evaluation.report (Join-Path $temp "results\fixture-mock") --out (Join-Path $temp "assets") --docs $temp }

Write-Host ""
Write-Host "=== SUMMARY ===" -ForegroundColor Cyan
foreach ($r in $results) {
    $label = if ($r.Pass) { "PASS" } else { "FAIL" }
    $color = if ($r.Pass) { "Green" } else { "Red" }
    Write-Host ("{0}  {1}  ({2}s)" -f $label, $r.Name, $r.Seconds) -ForegroundColor $color
}
$failed = @($results | Where-Object { -not $_.Pass }).Count
if ($failed -eq 0) {
    Write-Host ("TOTAL: PASS ({0} of {0} steps)" -f $results.Count) -ForegroundColor Green
} else {
    Write-Host ("TOTAL: FAIL ({0} of {1} steps failed)" -f $failed, $results.Count) -ForegroundColor Red
}
Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
exit $(if ($failed -eq 0) { 0 } else { 1 })

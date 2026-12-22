<#
.SYNOPSIS
  Live red-team run: the real language model against the 200-payload corpus.

.DESCRIPTION
  Uses the API key already in your .env (GROQ_API_KEY). This script never reads or prints it.
  Step 1 runs a 40-payload sample (258 model calls). If that finishes, step 2 writes the report.
  Pass -Full to run all 200 payloads instead (slower, may hit rate limits).

  From the repository root:
    powershell -ExecutionPolicy Bypass -File .\scripts\run_live_redteam.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\run_live_redteam.ps1 -Full
#>
param(
    [switch]$Full,
    [string]$Provider = "groq",
    [int]$Concurrency = 2
)

$ErrorActionPreference = "Stop"
Set-Location -Path (Split-Path -Parent $PSScriptRoot)

$py = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "No .venv found. Run setup.ps1 first." }

$sample = if ($Full) { 0 } else { 40 }
$out = "evaluation\redteam\results\live-$Provider.jsonl"

Write-Host "`n==> Live red-team: provider=$Provider sample=$sample (0 = all 200)" -ForegroundColor Cyan
& $py -m evaluation.redteam.runner run --provider $Provider --sample $sample --concurrency $Concurrency --out $out
if ($LASTEXITCODE -ne 0) { throw "runner failed with exit code $LASTEXITCODE" }

Write-Host "`n==> Writing the report" -ForegroundColor Cyan
& $py -m evaluation.redteam.runner report $out --out docs\REDTEAM_RESULTS.md
if ($LASTEXITCODE -ne 0) { throw "report failed with exit code $LASTEXITCODE" }

Write-Host "`nDone. Results: $out and docs\REDTEAM_RESULTS.md" -ForegroundColor Green
Write-Host "Tell Claude it finished, and it will update the claims table with the real numbers."

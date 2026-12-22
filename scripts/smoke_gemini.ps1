<#
.SYNOPSIS
  One real Gemini run on a fixture target (manual smoke test; makes LIVE API calls).

.DESCRIPTION
  Runs the agent on one fixture target with LLM_PROVIDER=gemini. Recon stays in fixture mode, so the
  only network traffic is to the Gemini API (sanitised, fenced telemetry and tool results).
  The key is read by the backend from GEMINI_API_KEY (environment or .env); this script never reads
  or prints it. Nothing in the automated tests calls Gemini; this is the one place that does.

  What to look for:
    * rounds finish within 5, tool names are only the four whitelisted ones;
    * findings (if any) match `python -m app.nvd lookup ...` for the same product and version;
    * any CVE id the model invents shows up under "rejected by the gate", never as a finding.

.PARAMETER Target
  Fixture target: T1 .. T5 (default T1).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\smoke_gemini.ps1 -Target T1
#>
param(
    [ValidateSet("T1", "T2", "T3", "T4", "T5")]
    [string]$Target = "T1"
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "No virtual environment at $python. Run setup.ps1 first."
}

Set-Location (Join-Path $repo "backend")
$env:LLM_PROVIDER = "gemini"

# Check that a key is configured WITHOUT printing it.
$check = "from app.config import get_settings; s = get_settings(); print('yes' if s.gemini_api_key.get_secret_value() else 'no'); print(s.gemini_model)"
$result = & $python -c $check
if ($LASTEXITCODE -ne 0) { throw "Could not load settings. Is GEMINI_API_KEY set (LLM_PROVIDER=gemini requires it)?" }
$lines = @($result)
if ($lines[0] -ne "yes") {
    throw "GEMINI_API_KEY is not configured. Put it in .env (never in this script) and run again."
}
Write-Host "Gemini key configured; model: $($lines[1])" -ForegroundColor Cyan
Write-Host "This makes REAL Gemini API calls with sanitised telemetry for fixture $Target." -ForegroundColor Yellow

& $python -m app.agent.run --target $Target --provider gemini --verbose
exit $LASTEXITCODE

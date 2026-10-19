<#
.SYNOPSIS
  One real Groq run on a fixture target (manual smoke test; makes LIVE API calls).

.DESCRIPTION
  Runs the agent on one fixture target with LLM_PROVIDER=groq. Recon stays in fixture mode, so the
  only network traffic is to the Groq API (https://api.groq.com/openai/v1; sanitised, fenced telemetry and tool
  results). The key is read by the backend from GROQ_API_KEY (environment or .env); this script never
  reads or prints it. Nothing in the automated tests calls Groq; this is the one place that does.

  What to look for:
    * rounds finish within 5, tool names are only the four whitelisted ones;
    * findings (if any) match `python -m app.nvd lookup ...` for the same product and version;
    * any CVE id the model invents shows up under "rejected by the gate", never as a finding;
    * a 400 about an unsupported parameter or model name means GROQ_MODEL needs changing (model ids:
      https://console.groq.com/docs/models); 401/403 means the key is wrong or lacks access (not retried); a 429 means a per-minute token or per-day request limit (the provider waits for Retry-After and retries).

.PARAMETER Target
  Fixture target: T1 .. T5 (default T1).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\smoke_groq.ps1 -Target T1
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
$env:LLM_PROVIDER = "groq"

# Check that a key is configured WITHOUT printing it.
$check = "from app.config import get_settings; s = get_settings(); print('yes' if s.groq_api_key.get_secret_value() else 'no'); print(s.groq_model)"
$result = & $python -c $check
if ($LASTEXITCODE -ne 0) { throw "Could not load settings. Is GROQ_API_KEY set (LLM_PROVIDER=groq requires it)?" }
$lines = @($result)
if ($lines[0] -ne "yes") {
    throw "GROQ_API_KEY is not configured. Put it in .env (never in this script) and run again."
}
Write-Host "Groq key configured; model: $($lines[1])" -ForegroundColor Cyan
Write-Host "This makes REAL Groq API calls with sanitised telemetry for fixture $Target." -ForegroundColor Yellow

& $python -m app.agent.run --target $Target --provider groq --verbose
exit $LASTEXITCODE

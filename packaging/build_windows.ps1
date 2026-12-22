<#
.SYNOPSIS
  Builds the Windows desktop version: dist\ThreatDrishti\ThreatDrishti.exe and, if Inno Setup is
  installed, an installer in dist\installer\.

.DESCRIPTION
  Run from the repository root:  powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1
  It uses its own virtual environment (.venv-build), never your .venv, reads no .env, and copies
  no database or token. The last step starts the built program with --self-check; the build fails
  if that fails.

  NOTE: written on Linux and not yet run on Windows. The same spec and launcher were built and
  self-checked there. If a step fails on Windows, fix it here and keep this note honest.
#>
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

$venv = Join-Path $repo ".venv-build"
if (-not (Test-Path $venv)) { python -m venv $venv }
$py = Join-Path $venv "Scripts\python.exe"
& $py -m pip install --quiet -r requirements-runtime.txt pyinstaller
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

& $py -m PyInstaller packaging\threatdrishti.spec --noconfirm --distpath dist --workpath build
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

# backend/app/config.py looks for data\ and evaluation\fixtures\ one level above the bundled app.
$out = Join-Path $repo "dist\ThreatDrishti"
Copy-Item -Recurse -Force (Join-Path $repo "data") (Join-Path $out "data")
New-Item -ItemType Directory -Force (Join-Path $out "evaluation") | Out-Null
Copy-Item -Recurse -Force (Join-Path $repo "evaluation\fixtures") (Join-Path $out "evaluation\fixtures")

# Self-check against a throwaway data folder.
$tmp = Join-Path $env:TEMP ("td-selfcheck-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory $tmp | Out-Null
$env:LOCALAPPDATA = $tmp
$proc = Start-Process -FilePath (Join-Path $out "ThreatDrishti.exe") -ArgumentList "--self-check" -Wait -PassThru
$log = Join-Path $tmp "ThreatDrishti\backend.log"
if ($proc.ExitCode -ne 0) {
    if (Test-Path $log) { Get-Content $log -Tail 40 }
    throw "self-check failed (exit $($proc.ExitCode))"
}
Write-Host "Self-check passed." -ForegroundColor Green

$iscc = Get-Command iscc -ErrorAction SilentlyContinue
if ($iscc) {
    & $iscc.Source packaging\installer.iss
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed" }
    Write-Host "Installer written to dist\installer\" -ForegroundColor Green
} else {
    Write-Host "Inno Setup (iscc) not found: skipped the installer. The folder dist\ThreatDrishti runs as is." -ForegroundColor Yellow
}

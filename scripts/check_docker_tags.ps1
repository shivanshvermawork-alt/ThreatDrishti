<#
.SYNOPSIS
  Checks that every image tag in evaluation\docker\docker-compose.yml exists (docker manifest inspect).

.DESCRIPTION
  Read-only: nothing is pulled or started. Prints a PASS/FAIL table and writes the result, with the
  date, to evaluation\docker\verified_tags.json. If the plain Tomcat tag is not found it lists which
  suffixed tags (for example 9.0.30-jdk8) do exist; it never changes the compose file for you. The
  compose file is the one source of truth: ground_truth.json and docs\SPEC.md are compared with it by
  the tests.

  Exit code: 0 all tags found, 1 some tag not found or not checkable, 3 Docker is not running.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\check_docker_tags.ps1
#>
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "No virtual environment: run setup.ps1 first." }
Set-Location $repo
& $python evaluation\run_benchmark.py check-tags
exit $LASTEXITCODE

<#
.SYNOPSIS
  Stops the ThreatDrishtiAI backend that start.ps1 (or demo_prep.ps1) started.

.DESCRIPTION
  Stops the process recorded in .backend.pid, and any uvicorn "app.main:app" process listening on the
  port. It refuses to touch a process whose command line is not our backend, so it can never close an
  unrelated program that happens to use the port.

.PARAMETER Port
  The backend port (default 8000).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\stop.ps1
#>
param([int]$Port = 8000)

$ErrorActionPreference = "Continue"
$pidFile = Join-Path $PSScriptRoot ".backend.pid"
$stopped = 0

function Test-OurBackend([int]$ProcessId) {
    $info = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
    return ($null -ne $info) -and ($info.CommandLine -match "app\.main:app")
}

$candidates = New-Object System.Collections.Generic.HashSet[int]
if (Test-Path $pidFile) {
    $recorded = 0
    if ([int]::TryParse((Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1), [ref]$recorded)) {
        [void]$candidates.Add($recorded)
    }
}
Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [void]$candidates.Add([int]$_.OwningProcess) }

foreach ($candidate in $candidates) {
    if (-not (Get-Process -Id $candidate -ErrorAction SilentlyContinue)) { continue }
    if (Test-OurBackend $candidate) {
        # also stop uvicorn's reload/worker children, if any
        Get-CimInstance Win32_Process -Filter "ParentProcessId=$candidate" -ErrorAction SilentlyContinue |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Stop-Process -Id $candidate -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped the backend (process $candidate)." -ForegroundColor Green
        $stopped++
    } else {
        Write-Host "Process $candidate is using port $Port but is not the ThreatDrishtiAI backend; left alone." -ForegroundColor Yellow
    }
}
Remove-Item $pidFile -ErrorAction SilentlyContinue
if ($stopped -eq 0) { Write-Host "No ThreatDrishtiAI backend was running." -ForegroundColor Gray }

<#
.SYNOPSIS
  One command to run Heracross: makes sure Docker Desktop and the lab cluster
  are up, starts the backend, and opens the dashboard in your browser.

.PARAMETER BindAll
  Bind the backend to 0.0.0.0 instead of 127.0.0.1, so another machine (e.g. a
  Kali VM) can open the dashboard at http://<this-host-ip>:8000/. Only use this
  on a trusted lab network: it exposes the approve/enforce controls to anyone
  who can reach the port.

.USAGE
  From D:\Projects\heracross:   .\scripts\start.ps1
  For the Kali demo:            .\scripts\start.ps1 -BindAll
  Keep this window open while you use Heracross; Ctrl+C stops it.
#>
param([switch]$BindAll)

$ErrorActionPreference = "Continue"
$bindHost = if ($BindAll) { "0.0.0.0" } else { "127.0.0.1" }
$root = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $root "backend"
$url = "http://127.0.0.1:8000/"

# Tools installed during this PowerShell session may not be on PATH yet.
$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")

function Test-Backend {
    try { return (Invoke-WebRequest "${url}health" -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200 } catch { return $false }
}

if (Test-Backend) {
    Write-Host "Heracross is already running. Opening $url" -ForegroundColor Green
    Start-Process $url
    exit 0
}

Write-Host "==> Checking Docker Desktop" -ForegroundColor Cyan
docker info --format "{{.ServerVersion}}" 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Starting Docker Desktop (this can take a minute)..."
    Start-Process "$env:LOCALAPPDATA\Programs\DockerDesktop\Docker Desktop.exe"
    $deadline = (Get-Date).AddMinutes(4)
    do {
        Start-Sleep -Seconds 5
        docker info --format "{{.ServerVersion}}" 2>$null | Out-Null
    } until ($LASTEXITCODE -eq 0 -or (Get-Date) -gt $deadline)
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Docker Desktop did not start. Open it manually, wait until it says it's running, then re-run this script." -ForegroundColor Red
        exit 1
    }
}

Write-Host "==> Checking the lab cluster" -ForegroundColor Cyan
if ((kind get clusters 2>$null) -notcontains "heracross") {
    Write-Host "No lab cluster found; building it now with setup.ps1 (about 3 minutes)..."
    & (Join-Path $PSScriptRoot "setup.ps1")
    if ($LASTEXITCODE -ne 0) { exit 1 }
} else {
    docker start heracross-control-plane 2>$null | Out-Null
    $deadline = (Get-Date).AddMinutes(3)
    do {
        Start-Sleep -Seconds 3
        kubectl get nodes 2>$null | Out-Null
    } until ($LASTEXITCODE -eq 0 -or (Get-Date) -gt $deadline)
    foreach ($ns in "hx-dmz", "hx-app", "hx-data") {
        kubectl wait --for=condition=Ready pods --all -n $ns --timeout=240s | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "Workloads in $ns are not ready. Try .\scripts\setup.ps1 to rebuild the lab." -ForegroundColor Red
            exit 1
        }
    }
    Write-Host "Lab workloads are ready."
}

if (-not (Test-Path (Join-Path $backend ".venv\Scripts\python.exe"))) {
    Write-Host "==> First run: creating the Python environment" -ForegroundColor Cyan
    python -m venv (Join-Path $backend ".venv")
    & (Join-Path $backend ".venv\Scripts\python.exe") -m pip install -q -r (Join-Path $backend "requirements.txt")
}

# Open the browser once the server answers.
Start-Job -ArgumentList $url {
    param($u)
    for ($i = 0; $i -lt 60; $i++) {
        try { Invoke-WebRequest "${u}health" -UseBasicParsing -TimeoutSec 2 | Out-Null; Start-Process $u; return } catch { Start-Sleep -Seconds 1 }
    }
} | Out-Null

Write-Host ""
Write-Host "==> Starting Heracross at $url  (keep this window open; Ctrl+C to stop)" -ForegroundColor Green
if ($BindAll) { Write-Host "    (bound to 0.0.0.0 - reachable from other machines on this network)" -ForegroundColor Yellow }
Set-Location $backend
& ".venv\Scripts\python.exe" -m uvicorn app.main:app --host $bindHost --port 8000

<#
.SYNOPSIS
  Brings up the entire Heracross lab from scratch: Kind cluster + Calico CNI
  + zoned workloads (dmz / app / data), ready for the backend to connect to.

.NOTES
  Requires Docker Desktop, kubectl, and kind on PATH.
  Safe to re-run: reuses the "heracross" cluster if it already exists.
#>

# Native tools (docker, kind) write normal progress to stderr, which
# PowerShell 5.1 can turn into fatal errors under "Stop". Check exit codes
# explicitly instead.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot

function Assert-Ok($step) {
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: $step (exit code $LASTEXITCODE)" -ForegroundColor Red
        exit 1
    }
}

function Require-Command($name) {
    if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
        Write-Host "'$name' was not found on PATH. Install it first (see README.md)." -ForegroundColor Red
        exit 1
    }
}

Write-Host "==> Checking required tools" -ForegroundColor Cyan
Require-Command docker
Require-Command kubectl
Require-Command kind

Write-Host "==> Creating Kind cluster (if it doesn't already exist)" -ForegroundColor Cyan
$existing = kind get clusters 2>$null
if ($existing -notcontains "heracross") {
    kind create cluster --config "$root\cluster\kind-config.yaml"
    Assert-Ok "kind create cluster"
} else {
    Write-Host "Cluster 'heracross' already exists, reusing it."
}

Write-Host "==> Installing Calico CNI" -ForegroundColor Cyan
kubectl apply -f "$root\cluster\calico.yaml" | Out-Null
Assert-Ok "apply calico"
kubectl wait --for=condition=Ready nodes --all --timeout=180s
Assert-Ok "wait for nodes"
kubectl wait --for=condition=Ready pods --all -n kube-system --timeout=180s
Assert-Ok "wait for kube-system"

Write-Host "==> Building workload images" -ForegroundColor Cyan
docker build -q -t heracross-app:dev "$root\cluster\images\app"
Assert-Ok "build heracross-app"
docker build -q -t heracross-probe:dev "$root\cluster\images\probe"
Assert-Ok "build heracross-probe"
docker build -q -t heracross-attacker:dev "$root\cluster\images\attacker"
Assert-Ok "build heracross-attacker"

Write-Host "==> Loading images into the Kind cluster" -ForegroundColor Cyan
kind load docker-image heracross-app:dev --name heracross
Assert-Ok "load heracross-app"
kind load docker-image heracross-probe:dev --name heracross
Assert-Ok "load heracross-probe"
kind load docker-image heracross-attacker:dev --name heracross
Assert-Ok "load heracross-attacker"

Write-Host "==> Removing the v1 single-namespace lab if present" -ForegroundColor Cyan
kubectl delete namespace heracross-lab --ignore-not-found
Assert-Ok "delete legacy namespace"

Write-Host "==> Deploying zoned workloads (dmz / app / data)" -ForegroundColor Cyan
foreach ($manifest in "00-namespaces.yaml", "10-data.yaml", "20-app.yaml", "30-dmz.yaml") {
    kubectl apply -f "$root\cluster\manifests\$manifest"
    Assert-Ok "apply $manifest"
}
foreach ($ns in "hx-dmz", "hx-app", "hx-data") {
    kubectl wait --for=condition=Ready pods --all -n $ns --timeout=300s
    Assert-Ok "wait for pods in $ns"
}

Write-Host ""
Write-Host "==> Lab environment is up." -ForegroundColor Green
kubectl get pods -A -l "app in (web,api,auth,worker,db,cache)" -o wide

Write-Host ""
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "  cd backend"
Write-Host "  python -m venv .venv"
Write-Host "  .venv\Scripts\python.exe -m pip install -r requirements.txt"
Write-Host "  .venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
Write-Host "  Then open http://127.0.0.1:8000/ in a browser."

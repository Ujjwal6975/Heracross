<#
.SYNOPSIS
  Brings up the entire Heracross lab environment from scratch:
  Kind cluster + Calico CNI + Web/API/DB workloads, ready for the backend
  to connect to.

.NOTES
  Requires Docker Desktop, kubectl, and kind already installed and on PATH.
  Safe to re-run: skips cluster creation if "heracross" already exists.
#>

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

function Require-Command($name) {
    if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
        Write-Error "'$name' was not found on PATH. Install it first (see README.md)."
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
} else {
    Write-Host "Cluster 'heracross' already exists, skipping creation."
}

Write-Host "==> Installing Calico CNI" -ForegroundColor Cyan
kubectl apply -f "$root\cluster\calico.yaml"
kubectl wait --for=condition=Ready nodes --all --timeout=180s
kubectl wait --for=condition=Ready pods --all -n kube-system --timeout=180s

Write-Host "==> Building workload images" -ForegroundColor Cyan
docker build -t heracross-web:dev "$root\cluster\images\web"
docker build -t heracross-api:dev "$root\cluster\images\api"

Write-Host "==> Loading images into the Kind cluster" -ForegroundColor Cyan
kind load docker-image heracross-web:dev --name heracross
kind load docker-image heracross-api:dev --name heracross

Write-Host "==> Deploying Web / API / Database workloads" -ForegroundColor Cyan
kubectl apply -f "$root\cluster\manifests\00-namespace.yaml"
kubectl apply -f "$root\cluster\manifests\10-db-deployment.yaml"
kubectl apply -f "$root\cluster\manifests\20-api-deployment.yaml"
kubectl apply -f "$root\cluster\manifests\30-web-deployment.yaml"
kubectl wait --for=condition=Ready pods --all -n heracross-lab --timeout=180s

Write-Host ""
Write-Host "==> Lab environment is up." -ForegroundColor Green
kubectl get pods -n heracross-lab -o wide

Write-Host ""
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "  cd backend"
Write-Host "  python -m venv .venv"
Write-Host "  .venv\Scripts\python.exe -m pip install -r requirements.txt"
Write-Host "  .venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
Write-Host "  Then open http://127.0.0.1:8000/ in a browser."

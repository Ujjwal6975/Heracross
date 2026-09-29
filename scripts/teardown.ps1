<#
.SYNOPSIS
  Tears down the Heracross Kind cluster entirely (deletes the cluster and
  all workloads/policies in it). Does not touch the backend venv or SQLite
  store -- delete backend\heracross.db manually if you want a fully fresh
  recommendation/audit history too.
#>

$ErrorActionPreference = "Stop"

Write-Host "==> Deleting Kind cluster 'heracross'" -ForegroundColor Cyan
kind delete cluster --name heracross
Write-Host "Done." -ForegroundColor Green

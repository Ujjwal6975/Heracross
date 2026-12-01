<#
.SYNOPSIS
  Exposes the lab's `web` service to other machines (e.g. a Kali VM) so you can
  run reconnaissance against the app's public entry point from the attacker
  machine during the demo.

.PARAMETER Port
  Host port to publish on (default 8080). From Kali, browse/scan
  http://<this-host-ip>:<port>.

.NOTES
  This uses `kubectl port-forward --address 0.0.0.0`, which proxies straight to
  the pod through the API server. That is fine for REACHING the app from Kali,
  but it BYPASSES Kubernetes NetworkPolicy - so it is only for hitting the
  intended public entry point, NOT for demonstrating deflection. The deflected
  attack is the in-cluster lateral movement shown in the dashboard's Adversary
  view. Keep this window open; Ctrl+C stops the forward.
#>
param([int]$Port = 8080)

$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")

$hostIp = (Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and $_.PrefixOrigin -ne "WellKnown" } |
    Select-Object -First 1).IPAddress

Write-Host "Exposing the lab 'web' service on port $Port for external machines." -ForegroundColor Cyan
if ($hostIp) { Write-Host "From Kali, target:  http://$hostIp`:$Port   (scan with: nmap -Pn -p $Port $hostIp)" -ForegroundColor Green }
Write-Host "Reminder: this path bypasses NetworkPolicy; it is the entry-point demo, not the deflection." -ForegroundColor Yellow
Write-Host ""
kubectl port-forward --address 0.0.0.0 -n hx-dmz svc/web "${Port}:8000"

<#
.SYNOPSIS
  Publishes the Acme employee portal (the lab's internet-facing `web`
  service) to the Kali VM, so the demo has a real "outside" view: from Kali
  the company is one web portal and nothing else.

.PARAMETER Port
  Port to publish on (default 8080).

.NOTES
  - Binds ONLY to localhost and the VirtualBox host-only adapter
    (usually 192.168.56.1), never to your Wi-Fi/LAN, so nothing outside the
    PC <-> VM network can see the lab.
  - Set the Kali VM's network adapter to "Host-only Adapter" in VirtualBox
    (VM Settings > Network). You do that yourself; this script never touches
    the VM.
  - Uses `kubectl port-forward`, which enters the pod directly. That is the
    legitimate front door (internet -> web is declared intent). The
    lateral-movement part of the demo is the dashboard's Attack story.
  - Windows may ask once whether kubectl may accept connections: allow it on
    private networks.
  - Keep this window open; Ctrl+C stops publishing.
#>
param([int]$Port = 8080)

$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")

# Windows usually names the adapter "Ethernet N"; its description is what
# says VirtualBox Host-Only, so match on either.
$vboxIfIndex = Get-NetAdapter -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceDescription -like "*VirtualBox*Host-Only*" -or $_.Name -like "*VirtualBox*" -or $_.Name -like "*Host-Only*" } |
    Select-Object -ExpandProperty ifIndex
$hostOnly = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $vboxIfIndex -contains $_.InterfaceIndex } |
    Select-Object -First 1

$addresses = "127.0.0.1"
if ($hostOnly) {
    $addresses = "127.0.0.1,$($hostOnly.IPAddress)"
    Write-Host "VirtualBox host-only network found: $($hostOnly.IPAddress) ($($hostOnly.InterfaceAlias))" -ForegroundColor Green
    Write-Host ""
    Write-Host "From Kali (adapter set to Host-only):" -ForegroundColor Cyan
    Write-Host "  Portal:   http://$($hostOnly.IPAddress):$Port"
    Write-Host "  Scan:     nmap -Pn -p 1-10000 $($hostOnly.IPAddress)"
    Write-Host "  Expect:   only $Port is published by the lab. The database and cache are never reachable from outside."
} else {
    Write-Host "No VirtualBox host-only adapter found, so publishing on localhost only." -ForegroundColor Yellow
    Write-Host "In VirtualBox: File > Tools > Network Manager > Host-only Networks, create one, then set the Kali VM's adapter to it."
}
Write-Host ""
Write-Host "Demo login on the portal: riya.kapoor / Acme@2026 (fictional employee)" -ForegroundColor Cyan
Write-Host "Keep this window open; Ctrl+C stops publishing." -ForegroundColor DarkGray
Write-Host ""
kubectl port-forward --address $addresses -n hx-dmz svc/web "${Port}:8000"

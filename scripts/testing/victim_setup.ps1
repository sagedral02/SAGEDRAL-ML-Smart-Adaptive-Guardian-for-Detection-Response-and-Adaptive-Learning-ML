<#
SAGEDRAL-ML Lab — Setup laptop VICTIM (Windows, Wi-Fi ke AP Linux "SAGEDRAL-VICTIM")

Jalankan di PowerShell **Administrator** pada laptop victim:
    powershell -ExecutionPolicy Bypass -File .\victim_setup.ps1            # renew IP + firewall + web server :80
    powershell -ExecutionPolicy Bypass -File .\victim_setup.ps1 -NoServer  # tanpa web server
    powershell -ExecutionPolicy Bypass -File .\victim_setup.ps1 -Cleanup   # hapus rule firewall lab

Hasil yang diharapkan: IP 192.168.20.50, gateway 192.168.20.1, web server :80 menjawab.
Tidak butuh Python: bila python tidak ada, dipakai web server PowerShell (HttpListener).
#>
param([switch]$NoServer, [switch]$Cleanup, [int]$Port = 80)

$ErrorActionPreference = 'Stop'
$ExpectIP = '192.168.20.50'; $Gateway = '192.168.20.1'; $Ssid = 'SAGEDRAL-VICTIM'
function Ok($m)   { Write-Host "[OK]   $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[WARN] $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "[FAIL] $m" -ForegroundColor Red }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
         ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Fail 'Jalankan PowerShell sebagai Administrator.'; exit 1 }

$rules = 'SAGEDRAL Lab - ICMPv4', "SAGEDRAL Lab - Port $Port HTTP"
if ($Cleanup) {
    foreach ($r in $rules) { Remove-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue }
    Ok 'Rule firewall lab dihapus.'; exit 0
}

# 1. Pastikan terhubung ke SSID lab
$wifi = netsh wlan show interfaces | Out-String
if ($wifi -notmatch "SSID\s+:\s+$Ssid") { Warn "Wi-Fi belum terhubung ke '$Ssid'. Menghubungkan..."; netsh wlan connect name=$Ssid | Out-Null; Start-Sleep 8 }
$alias = (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and ($_.PhysicalMediaType -match '802\.11' -or $_.Name -match 'Wi-?Fi|WLAN') } | Select-Object -First 1).Name
if (-not $alias) { Fail 'Adapter Wi-Fi aktif tidak ditemukan.'; exit 1 }
Ok "Adapter Wi-Fi: $alias"

# 2. Pastikan IP via DHCP (hapus IP statis lama) lalu renew -> reservasi .50
$ipif = Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4
if ($ipif.Dhcp -ne 'Enabled') {
    Warn 'IP statis terdeteksi -> dikembalikan ke DHCP.'
    Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetRoute -InterfaceAlias $alias -DestinationPrefix 0.0.0.0/0 -Confirm:$false -ErrorAction SilentlyContinue
    Set-NetIPInterface -InterfaceAlias $alias -Dhcp Enabled
}
ipconfig /release "$alias" | Out-Null
ipconfig /renew "$alias" | Out-Null
Start-Sleep 3
$ip = (Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv4 | Where-Object { $_.PrefixOrigin -ne 'WellKnown' }).IPAddress
if ($ip -eq $ExpectIP) { Ok "IP = $ip" } else { Fail "IP = $ip (harusnya $ExpectIP). Minta LNX cek reservasi DHCP (VICTIM_MAC)." }
Write-Host "       MAC adapter: $((Get-NetAdapter -Name $alias).MacAddress)"
if (Test-Connection $Gateway -Count 2 -Quiet) { Ok "ping gateway $Gateway" } else { Fail "gateway $Gateway tidak reply" }

# 3. Firewall: ICMP + HTTP inbound
if (-not (Get-NetFirewallRule -DisplayName $rules[0] -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $rules[0] -Protocol ICMPv4 -IcmpType 8 -Direction Inbound -Action Allow | Out-Null }
if (-not (Get-NetFirewallRule -DisplayName $rules[1] -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $rules[1] -Protocol TCP -LocalPort $Port -Direction Inbound -Action Allow | Out-Null }
Ok "Firewall: ICMP + TCP/$Port inbound diizinkan"

# Jaringan lab tanpa internet sering diberi profil Public -> pakai Private agar rule berlaku konsisten
try { Set-NetConnectionProfile -InterfaceAlias $alias -NetworkCategory Private; Ok 'Profil jaringan = Private' } catch { Warn 'Tidak bisa set profil Private (abaikan bila rule tetap jalan).' }

if ($NoServer) { exit 0 }

# 4. Web server :80
$busy = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($busy) { Warn "Port $Port sudah dipakai PID $($busy[0].OwningProcess) -> tidak menjalankan server baru."; exit 0 }

$root = Join-Path $env:PUBLIC 'sagedral-victim-www'
New-Item -ItemType Directory -Force -Path $root | Out-Null
Set-Content -Path (Join-Path $root 'index.html') -Encoding UTF8 -Value "<html><body><h1>SAGEDRAL-ML Lab Victim</h1><p>$env:COMPUTERNAME - $ExpectIP</p></body></html>"

$py = Get-Command python -ErrorAction SilentlyContinue
if ($py -and $py.Source -notmatch 'WindowsApps') {
    # Prefer the threaded victim_server.py (concurrent conns + /search endpoint),
    # needed for a REAL Slowloris test and a sqlmap/WebAttack target (F-016).
    $vsrv = Join-Path $PSScriptRoot 'victim_server.py'
    if (-not (Test-Path $vsrv)) {
        $vsrv = Join-Path $root 'victim_server.py'
        try {
            Invoke-WebRequest -UseBasicParsing -OutFile $vsrv `
              -Uri 'https://raw.githubusercontent.com/sagedral02/SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/main/scripts/testing/victim_server.py'
        } catch { $vsrv = $null }
    }
    if ($vsrv) {
        Ok "Menjalankan victim_server.py (threaded, /search) di :$Port. Ctrl+C untuk stop."
        & $py.Source $vsrv --port $Port --bind 0.0.0.0
    } else {
        Ok "victim_server.py tak tersedia -> fallback python -m http.server $Port (single-thread)."
        Set-Location $root; & $py.Source -m http.server $Port --bind 0.0.0.0
    }
} else {
    Ok "Python tidak ada -> web server PowerShell di http://+:$Port/ (folder $root). Ctrl+C untuk stop."
    $l = New-Object System.Net.HttpListener; $l.Prefixes.Add("http://+:$Port/"); $l.Start()
    try {
        while ($l.IsListening) {
            $ctx = $l.GetContext()
            $path = Join-Path $root ($ctx.Request.Url.AbsolutePath.TrimStart('/'))
            if (-not (Test-Path $path -PathType Leaf)) { $path = Join-Path $root 'index.html' }
            $bytes = [IO.File]::ReadAllBytes($path)
            $ctx.Response.ContentType = 'text/html'; $ctx.Response.ContentLength64 = $bytes.Length
            $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length); $ctx.Response.Close()
            Write-Host ("{0} {1} {2} {3}" -f (Get-Date -Format 'HH:mm:ss'), $ctx.Request.RemoteEndPoint, $ctx.Request.HttpMethod, $ctx.Request.Url.AbsolutePath)
        }
    } finally { $l.Stop() }
}

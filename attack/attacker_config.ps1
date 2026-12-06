<#
    attacker_config.ps1 — Konfigurasi runtime laptop ATTACKER untuk SAGEDRAL-Attacker.exe.
    Dipanggil otomatis oleh attacker_app (exe sudah Administrator via manifest UAC).

    TIDAK membuka GUI (exe = GUI) dan TIDAK pip-install scapy (sudah dibundel).
    Hanya menyiapkan jaringan lab + memeriksa/menawarkan Npcap (driver capture).

      1. Renew DHCP di adapter Ethernet lab (-> 192.168.88.x dari Linux /
         fallback statis 192.168.88.10).
      2. Route ke victim (192.168.20.0/24) & mgmt (10.10.10.0/24) via gateway
         Linux 192.168.88.1 (default route internet Wi-Fi TIDAK diubah).
      3. Cek Npcap; tawarkan install via winget bila belum ada.
#>
param(
    [string]$GwLab     = "192.168.88.1",
    [string]$VictimNet = "192.168.20.0",
    [string]$MgmtNet   = "10.10.10.0",
    [string]$StaticIp  = "192.168.88.10"
)
$ErrorActionPreference = "Continue"

# ---- self-elevate (biasanya sudah admin dari exe) ----
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    exit
}

function Info($m){ Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

Write-Host "==== SAGEDRAL-ML - Attacker Auto-Config ====" -ForegroundColor Cyan

# ---- 1. adapter Ethernet lab + DHCP renew ----
$eth = Get-NetAdapter -Physical | Where-Object {
    $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Wi-?Fi|Wireless|Loopback|Virtual|Bluetooth"
} | Select-Object -First 1
if ($eth) {
    Info "Adapter lab: $($eth.Name) [$($eth.InterfaceDescription)]"
    try {
        route delete 192.168.20.0 2>$null | Out-Null
        route delete 10.10.10.0   2>$null | Out-Null
        Get-NetIPAddress -InterfaceIndex $eth.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.PrefixOrigin -eq 'Manual' } | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        netsh interface ip set address name="$($eth.Name)" source=dhcp | Out-Null
        netsh interface ip set dnsservers name="$($eth.Name)" source=dhcp | Out-Null
        ipconfig /release "$($eth.Name)" | Out-Null
        ipconfig /renew   "$($eth.Name)" | Out-Null
    } catch { Warn "renew DHCP gagal: $_" }
    Start-Sleep -Milliseconds 1200
    $ip = (Get-NetIPAddress -InterfaceIndex $eth.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
           Where-Object { $_.IPAddress -like "192.168.88.*" -and $_.PrefixOrigin -eq 'Dhcp' } | Select-Object -First 1)
    if ($ip) { Info "IP lab: $($ip.IPAddress) (VLAN88, DHCP)" }
    else {
        Warn "DHCP tak memberi 192.168.88.x -> pakai IP STATIS fallback $StaticIp."
        Warn "(Jika ini berulang: MikroTik belum ter-VLAN. Jalankan mikrotik_setup.py DARI LINUX, host 10.10.10.2.)"
        Set-NetIPInterface -InterfaceIndex $eth.ifIndex -Dhcp Disabled -ErrorAction SilentlyContinue
        Get-NetIPAddress -InterfaceIndex $eth.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.PrefixOrigin -ne 'Dhcp' } | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $eth.ifIndex -IPAddress $StaticIp -PrefixLength 24 -ErrorAction SilentlyContinue | Out-Null
        Start-Sleep -Milliseconds 400
        Info "IP lab (statis): $StaticIp /24 (gateway $GwLab)"
    }

    # Wi-Fi tetap jadi jalur internet (metric rendah), Ethernet lab metric tinggi.
    $wifi = Get-NetAdapter | Where-Object { $_.InterfaceDescription -match "Wi-?Fi|Wireless" -and $_.Status -eq "Up" } | Select-Object -First 1
    if ($wifi) { Set-NetIPInterface -InterfaceIndex $wifi.ifIndex -InterfaceMetric 10 -ErrorAction SilentlyContinue }
    Set-NetIPInterface -InterfaceIndex $eth.ifIndex -InterfaceMetric 400 -ErrorAction SilentlyContinue
} else {
    Warn "Adapter Ethernet lab tidak ditemukan. Colok kabel ke ether2 MikroTik."
}

# ---- 2. route ke victim & mgmt via gateway Linux (persistent) ----
Info "Pasang route victim/mgmt via $GwLab (default route internet tak diubah)"
route -p add $VictimNet mask 255.255.255.0 $GwLab metric 1 2>$null | Out-Null
route    add $VictimNet mask 255.255.255.0 $GwLab metric 1 2>$null | Out-Null
route -p add $MgmtNet   mask 255.255.255.0 $GwLab metric 1 2>$null | Out-Null
route    add $MgmtNet   mask 255.255.255.0 $GwLab metric 1 2>$null | Out-Null

# Bersihkan host-key DSA lama MikroTik pada 192.168.88.1 bila ada.
$kh = Join-Path $env:USERPROFILE ".ssh\known_hosts"
if ((Test-Path $kh) -and (Select-String -Path $kh -Pattern "^192\.168\.88\.1\s+ssh-dss" -Quiet)) {
    ssh-keygen -R 192.168.88.1 2>$null | Out-Null
    Info "Host key lama MikroTik (192.168.88.1) dibersihkan dari known_hosts."
}

# ---- 3. Npcap (driver capture, WAJIB untuk serangan spoofed) ----
$npcap = (Get-Service -Name npcap,npf -ErrorAction SilentlyContinue | Where-Object {$_.Status -eq 'Running'})
if ($npcap) { Info "Npcap aktif." }
else {
    Warn "Npcap TIDAK terdeteksi - WAJIB untuk serangan spoofed (S2..S5b)."
    Warn "Install: https://npcap.com/  (centang 'WinPcap API-compatible Mode')."
    $w = Get-Command winget -ErrorAction SilentlyContinue
    if ($w) {
        $ans = Read-Host "Coba install Npcap via winget sekarang? (y/N)"
        if ($ans -match '^(y|Y)') { winget install --id nmap.npcap -e --accept-package-agreements --accept-source-agreements }
    }
}

Write-Host "`n[OK] Konfigurasi selesai. Attacker Console sudah terbuka." -ForegroundColor Cyan
Write-Host "Jendela ini menutup sendiri dalam 8 detik..." -ForegroundColor DarkGray
Start-Sleep -Seconds 8

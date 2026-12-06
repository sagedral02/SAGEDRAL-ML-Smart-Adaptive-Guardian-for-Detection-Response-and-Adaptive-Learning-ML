<#
    victim_config.ps1 — Konfigurasi runtime laptop VICTIM untuk SAGEDRAL-Victim.exe.
    Dipanggil otomatis oleh victim_app (exe sudah Administrator via manifest UAC).

    TIDAK membuka GUI (exe = GUI). Hanya menyiapkan jaringan lab + firewall.

      1. Renew DHCP di adapter Ethernet lab (-> 192.168.20.50 dari Linux,
         gateway 192.168.20.1 / fallback statis).
      2. Set profil jaringan Private + buka firewall (ICMP + port web/decoy).
#>
param(
    [string]$Ports    = "80,21,22,23,3389,5900,8080",
    [string]$StaticIp = "192.168.20.50",
    [string]$Gw       = "192.168.20.1"
)
$ErrorActionPreference = "Continue"

# ---- self-elevate (biasanya sudah admin dari exe) ----
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Ports $Ports" -Verb RunAs
    exit
}

function Info($m){ Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

Write-Host "==== SAGEDRAL-ML - Victim Auto-Config ====" -ForegroundColor Cyan

# ---- 1. adapter Ethernet lab + DHCP renew ----
$eth = Get-NetAdapter -Physical | Where-Object {
    $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Wi-?Fi|Wireless|Loopback|Virtual|Bluetooth"
} | Select-Object -First 1
if ($eth) {
    Info "Adapter lab: $($eth.Name) [$($eth.InterfaceDescription)]"
    try {
        Set-NetIPInterface -InterfaceIndex $eth.ifIndex -Dhcp Enabled -ErrorAction SilentlyContinue
        ipconfig /release "$($eth.Name)" | Out-Null
        ipconfig /renew   "$($eth.Name)" | Out-Null
    } catch { Warn "renew DHCP gagal: $_" }
    Start-Sleep -Milliseconds 900
    $ip = (Get-NetIPAddress -InterfaceIndex $eth.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
           Where-Object { $_.IPAddress -like "192.168.20.*" } | Select-Object -First 1)
    if ($ip) {
        Info "IP victim: $($ip.IPAddress) (VLAN20, DHCP)"
        $detectedGw = (Get-NetRoute -InterfaceIndex $eth.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
        if ($detectedGw) { Info "Gateway: $detectedGw (harus 192.168.20.1 = Linux)" }
    } else {
        Warn "DHCP tak memberi 192.168.20.x -> pakai IP STATIS fallback $StaticIp (gw $Gw)."
        Warn "(Jika berulang: MikroTik belum ter-VLAN. Jalankan mikrotik_setup.py DARI LINUX, host 10.10.10.2.)"
        Set-NetIPInterface -InterfaceIndex $eth.ifIndex -Dhcp Disabled -ErrorAction SilentlyContinue
        Get-NetIPAddress -InterfaceIndex $eth.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.PrefixOrigin -ne 'Dhcp' } | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        Get-NetRoute -InterfaceIndex $eth.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $eth.ifIndex -IPAddress $StaticIp -PrefixLength 24 -DefaultGateway $Gw -ErrorAction SilentlyContinue | Out-Null
        Start-Sleep -Milliseconds 400
        Info "IP victim (statis): $StaticIp /24 gw $Gw"
    }
} else {
    Warn "Adapter Ethernet lab tidak ditemukan. Colok kabel ke ether3 MikroTik."
}

# ---- 2. profil Private + firewall ----
try { Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue; Info "Profil jaringan: Private" } catch {}
netsh advfirewall firewall delete rule name="SAGEDRAL-Lab ICMP" 2>$null | Out-Null
netsh advfirewall firewall delete rule name="SAGEDRAL-Lab Web"  2>$null | Out-Null
netsh advfirewall firewall add rule name="SAGEDRAL-Lab ICMP" protocol=icmpv4:8,any dir=in action=allow | Out-Null
netsh advfirewall firewall add rule name="SAGEDRAL-Lab Web" dir=in action=allow protocol=TCP localport=$Ports | Out-Null
Info "Firewall: ICMP + TCP $Ports dibuka."

Write-Host "`n[OK] Konfigurasi selesai. Victim Console sudah terbuka (klik START VICTIM)." -ForegroundColor Cyan
Write-Host "Jendela ini menutup sendiri dalam 8 detik..." -ForegroundColor DarkGray
Start-Sleep -Seconds 8

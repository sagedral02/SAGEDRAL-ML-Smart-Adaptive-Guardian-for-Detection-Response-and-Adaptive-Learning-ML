<#
    victim_launch.ps1 - ONE-SHOT: siapkan laptop VICTIM lalu buka GUI.
    Sekali jalan:
      powershell -ExecutionPolicy Bypass -File scripts\testing\victim_launch.ps1

    Otomatis:
      1. Minta hak Administrator (self-elevate).
      2. Renew DHCP di adapter Ethernet lab (-> 192.168.20.50 dari Linux, gateway
         192.168.20.1). TIDAK perlu set route manual (default gateway dari DHCP).
      3. Set profil jaringan Private + buka firewall (ICMP + port web/decoy).
      4. Buka victim_gui.py (web server + decoy listener + metrik live).

    Param:
      -Ports 80,21,22,23,3389,5900,8080   port yang dibuka di firewall
      -NoLaunch                           siapkan saja, jangan buka GUI
      -Cleanup                            hapus rule firewall lab
#>
param(
    [string]$Ports = "80,21,22,23,3389,5900,8080",
    [string]$StaticIp = "192.168.20.50",
    [string]$Gw       = "192.168.20.1",
    [switch]$NoLaunch,
    [switch]$Cleanup
)
$ErrorActionPreference = "Continue"

# ---- 1. self-elevate ----
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[*] Meminta hak Administrator..." -ForegroundColor Yellow
    $argline = "-ExecutionPolicy Bypass -File `"$PSCommandPath`" -Ports $Ports"
    if ($NoLaunch) { $argline += " -NoLaunch" }
    if ($Cleanup)  { $argline += " -Cleanup" }
    Start-Process powershell -ArgumentList $argline -Verb RunAs
    exit
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
function Info($m){ Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

Write-Host "==== SAGEDRAL-ML - Victim Launcher ====" -ForegroundColor Cyan

if ($Cleanup) {
    netsh advfirewall firewall delete rule name="SAGEDRAL-Lab ICMP" 2>$null | Out-Null
    netsh advfirewall firewall delete rule name="SAGEDRAL-Lab Web"  2>$null | Out-Null
    Info "Rule firewall lab dihapus."
    exit
}

# ---- 2. adapter Ethernet lab + DHCP renew ----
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

# ---- 3. profil Private + firewall ----
try { Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue; Info "Profil jaringan: Private" } catch {}
netsh advfirewall firewall delete rule name="SAGEDRAL-Lab ICMP" 2>$null | Out-Null
netsh advfirewall firewall delete rule name="SAGEDRAL-Lab Web"  2>$null | Out-Null
netsh advfirewall firewall add rule name="SAGEDRAL-Lab ICMP" protocol=icmpv4:8,any dir=in action=allow | Out-Null
netsh advfirewall firewall add rule name="SAGEDRAL-Lab Web" dir=in action=allow protocol=TCP localport=$Ports | Out-Null
Info "Firewall: ICMP + TCP $Ports dibuka."

# ---- 4. launch GUI ----
$py = $null
foreach ($cand in @("python","py")) {
    if (Get-Command $cand -ErrorAction SilentlyContinue) { $py = $cand; break }
}
$gui = Join-Path $ScriptDir "victim_gui.py"
if ($NoLaunch) { Info "Persiapan selesai (-NoLaunch). GUI: $gui" ; exit }
if ($py -and (Test-Path $gui)) {
    Info "Membuka Victim Console... (klik START VICTIM di GUI)"
    & $py $gui
} else {
    Warn "Python/berkas GUI tidak ada. Jalankan manual: python `"$gui`" atau python victim_server.py --port 80"
}

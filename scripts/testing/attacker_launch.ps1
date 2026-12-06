<#
    attacker_launch.ps1 - ONE-SHOT: siapkan laptop ATTACKER lalu buka GUI.
    Sekali jalan (klik-kanan > Run with PowerShell, atau jalankan dari terminal):
      powershell -ExecutionPolicy Bypass -File scripts\testing\attacker_launch.ps1

    Otomatis:
      1. Minta hak Administrator (self-elevate).
      2. Renew DHCP di adapter Ethernet lab (-> 192.168.88.x dari Linux).
      3. Pasang route ke victim & mgmt via gateway Linux 192.168.88.1
         (TANPA mengubah default route -> internet tetap via Wi-Fi rumah).
      4. Pastikan Python + scapy; cek Npcap (wajib untuk serangan spoofed).
      5. Buka attacker_gui.py.

    Param:
      -Target 192.168.20.50   IP victim (default)
      -GwLab  192.168.88.1    gateway lab (Linux VLAN88)
      -NoLaunch               siapkan saja, jangan buka GUI
      -Cleanup                hapus route lab yang dipasang script ini
#>
param(
    [string]$Target  = "192.168.20.50",
    [string]$GwLab    = "192.168.88.1",
    [string]$VictimNet = "192.168.20.0",
    [string]$MgmtNet   = "10.10.10.0",
    [string]$StaticIp  = "192.168.88.10",
    [switch]$NoLaunch,
    [switch]$Cleanup
)
$ErrorActionPreference = "Continue"

# ---- 1. self-elevate ----
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[*] Meminta hak Administrator..." -ForegroundColor Yellow
    $argline = "-ExecutionPolicy Bypass -File `"$PSCommandPath`" -Target $Target -GwLab $GwLab"
    if ($NoLaunch) { $argline += " -NoLaunch" }
    if ($Cleanup)  { $argline += " -Cleanup" }
    Start-Process powershell -ArgumentList $argline -Verb RunAs
    exit
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
function Info($m){ Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

Write-Host "==== SAGEDRAL-ML - Attacker Launcher ====" -ForegroundColor Cyan

if ($Cleanup) {
    route delete $VictimNet 2>$null | Out-Null
    route delete $MgmtNet  2>$null | Out-Null
    Info "Route lab dihapus."
    exit
}

# ---- 2. adapter Ethernet lab + DHCP renew ----
$eth = Get-NetAdapter -Physical | Where-Object {
    $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Wi-?Fi|Wireless|Loopback|Virtual|Bluetooth"
} | Select-Object -First 1
if ($eth) {
    Info "Adapter lab: $($eth.Name) [$($eth.InterfaceDescription)]"
    try {
        # Self-heal: buang IP STATIS basi (mis. fallback .88.10 dari run sebelumnya)
        # + route lab persisten, lalu kembalikan ke DHCP murni supaya tak bentrok.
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

# ---- 3. route ke victim & mgmt via gateway Linux (persistent) ----
Info "Pasang route victim/mgmt via $GwLab (default route internet tak diubah)"
route -p add $VictimNet mask 255.255.255.0 $GwLab metric 1 2>$null | Out-Null
route    add $VictimNet mask 255.255.255.0 $GwLab metric 1 2>$null | Out-Null
route -p add $MgmtNet   mask 255.255.255.0 $GwLab metric 1 2>$null | Out-Null
route    add $MgmtNet   mask 255.255.255.0 $GwLab metric 1 2>$null | Out-Null

# Bersihkan host-key DSA lama MikroTik pada 192.168.88.1 bila ada (kini 88.1 = Linux ED25519)
$kh = Join-Path $env:USERPROFILE ".ssh\known_hosts"
if ((Test-Path $kh) -and (Select-String -Path $kh -Pattern "^192\.168\.88\.1\s+ssh-dss" -Quiet)) {
    ssh-keygen -R 192.168.88.1 2>$null | Out-Null
    Info "Host key lama MikroTik (192.168.88.1) dibersihkan dari known_hosts."
}

# ---- 4. Python + scapy + Npcap ----
$py = $null
foreach ($cand in @("python","py")) {
    if (Get-Command $cand -ErrorAction SilentlyContinue) { $py = $cand; break }
}
if (-not $py) { Warn "Python tidak ditemukan. Install dari https://python.org (centang 'Add to PATH')."; }
else {
    $pyver = (& $py --version 2>&1 | Out-String).Trim()
    Info "Python: $pyver"
    & $py -c "import scapy" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Info "Memasang scapy (pip)..."
        & $py -m pip install --quiet scapy 2>$null
    }
    & $py -c "import scapy" 2>$null
    if ($LASTEXITCODE -eq 0) { Info "scapy siap." } else { Warn "scapy belum siap (skenario spoofed tak jalan)." }
}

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

# ---- 5. launch GUI ----
$gui = Join-Path $ScriptDir "attacker_gui.py"
if ($NoLaunch) { Info "Persiapan selesai (-NoLaunch). GUI: $gui" ; exit }
if ($py -and (Test-Path $gui)) {
    Info "Membuka Attacker Console..."
    & $py $gui
} else {
    Warn "Tidak bisa membuka GUI (python/berkas tidak ada). Jalankan manual: python $gui"
}

@echo off
REM ==========================================================================
REM SAGEDRAL-ML -- VICTIM (tinggal double-click / jalankan)
REM Membuka victim_launch.ps1 yang otomatis minta hak Administrator (UAC),
REM set IP VLAN20 (DHCP reservasi 192.168.20.50 / fallback statis), buka
REM firewall (ICMP+port web/decoy), lalu buka Victim Console. Klik START VICTIM.
REM ==========================================================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0victim_launch.ps1" %*
if %errorlevel% neq 0 (
  echo.
  echo [!] Terjadi masalah. Lihat pesan di atas.
  pause
)

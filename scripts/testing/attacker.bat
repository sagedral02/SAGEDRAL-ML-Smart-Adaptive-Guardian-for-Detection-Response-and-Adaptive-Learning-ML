@echo off
REM ==========================================================================
REM SAGEDRAL-ML -- ATTACKER (tinggal double-click / jalankan)
REM Membuka attacker_launch.ps1 yang otomatis minta hak Administrator (UAC),
REM set IP VLAN88 (DHCP reservasi 192.168.88.10 / fallback statis), cek
REM scapy+Npcap, lalu buka Attacker Console. Tak perlu ketik perintah apa pun.
REM ==========================================================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0attacker_launch.ps1" %*
if %errorlevel% neq 0 (
  echo.
  echo [!] Terjadi masalah. Lihat pesan di atas.
  pause
)

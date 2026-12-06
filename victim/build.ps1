<#
    build.ps1 — Bangun SAGEDRAL-Victim.exe (portabel, auto-admin, ikon kustom).

    Jalankan sekali di laptop mana pun yang punya Python 3.8+:
        powershell -ExecutionPolicy Bypass -File victim\build.ps1

    Hasil: victim\dist\SAGEDRAL-Victim.exe
      • onefile  : satu berkas, tanpa perlu Python di laptop tujuan.
      • uac-admin: otomatis minta Administrator (UAC) tiap dibuka (bind :80).
      • icon     : ikon SAGEDRAL (dari FECT.jpg) menggantikan ikon default.
      • bundling : tkinter + victim_config.ps1 ikut dibundel (GUI murni stdlib).

    Parameter:
      -Clean   hapus build/ dist/ lama sebelum membangun.
#>
param([switch]$Clean)
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Definition   # folder /victim
$Repo = Split-Path -Parent $Root
$Src  = Join-Path $Repo "scripts\testing"

function Info($m){ Write-Host "[+] $m" -ForegroundColor Green }

# ---- 1. tool build ----
Info "Memastikan PyInstaller + Pillow terpasang..."
python -m pip install --quiet --upgrade pyinstaller pillow
if ($LASTEXITCODE -ne 0) { throw "pip install gagal. Pastikan Python + internet tersedia." }

# ---- 2. ikon .ico + .png dari FECT.jpg ----
$srcImg = Join-Path $Repo "FECT.jpg"
$ico = Join-Path $Root "sagedral.ico"
$png = Join-Path $Root "sagedral.png"
Info "Membuat ikon dari $srcImg ..."
python (Join-Path $Root "make_icon.py") $srcImg $ico $png
if ($LASTEXITCODE -ne 0) { throw "pembuatan ikon gagal." }
Copy-Item $ico (Join-Path $Src "sagedral.ico") -Force
Copy-Item $png (Join-Path $Src "sagedral.png") -Force

# ---- 3. build exe ----
if ($Clean) {
    Remove-Item (Join-Path $Root "build"), (Join-Path $Root "dist") -Recurse -Force -ErrorAction SilentlyContinue
}
Info "Membangun exe (PyInstaller, bisa beberapa menit)..."
python -m PyInstaller `
    --noconfirm --clean --onefile --windowed --uac-admin `
    --name "SAGEDRAL-Victim" `
    --icon $ico `
    --paths $Src `
    --add-data "$ico;." `
    --add-data "$png;." `
    --add-data "$(Join-Path $Root 'victim_config.ps1');." `
    --distpath (Join-Path $Root "dist") `
    --workpath (Join-Path $Root "build") `
    --specpath $Root `
    (Join-Path $Root "victim_app.py")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller gagal." }

Info "SELESAI. EXE portabel: $(Join-Path $Root 'dist\SAGEDRAL-Victim.exe')"
Write-Host "    Salin berkas .exe itu ke laptop victim mana pun lalu klik 2x." -ForegroundColor DarkGray

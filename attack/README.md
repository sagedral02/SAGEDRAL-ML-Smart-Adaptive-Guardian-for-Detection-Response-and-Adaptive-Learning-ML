# SAGEDRAL-ML — Attacker (.exe portabel)

Mengubah `scripts/testing/attacker_gui.py` menjadi satu berkas `.exe` yang bisa
dipindah ke laptop **Attacker** Windows mana pun, tanpa perlu Python terpasang.

## Isi folder

| Berkas | Fungsi |
|--------|--------|
| `build.ps1` | Skrip build sekali-jalan (buat ikon + bungkus exe). |
| `attacker_app.py` | Titik masuk exe: spawn PowerShell konfigurasi lalu buka GUI. |
| `attacker_config.ps1` | Konfigurasi jaringan lab + cek Npcap (jalan otomatis saat exe dibuka). |
| `make_icon.py` | Pembuat ikon `.ico`/`.png` dari `FECT.jpg`. |
| `dist/SAGEDRAL-Attacker.exe` | **Hasil build** — inilah yang dipindah ke laptop attacker. |

## Cara build (sekali, di laptop yang punya Python 3.8+)

```powershell
powershell -ExecutionPolicy Bypass -File attack\build.ps1
# atau build bersih:
powershell -ExecutionPolicy Bypass -File attack\build.ps1 -Clean
```

Hasilnya: `attack\dist\SAGEDRAL-Attacker.exe`.

## Cara pakai (di laptop attacker mana pun)

1. Salin `SAGEDRAL-Attacker.exe` ke laptop attacker.
2. Klik 2x → Windows minta **Administrator** (UAC) otomatis → **Ya**.
3. Sebuah jendela **PowerShell** terbuka otomatis: menata IP VLAN88, route ke
   victim/mgmt, dan mengecek **Npcap** (menawarkan install bila belum ada).
4. **Attacker Console** (GUI) terbuka dengan ikon SAGEDRAL.

## Catatan

- **Dependensi Python** (tkinter, scapy, ssh_diag) sudah **dibundel** di dalam exe.
- **Npcap** adalah driver sistem yang **tidak bisa dibundel**; `attacker_config.ps1`
  mengeceknya dan menawarkan pemasangan via `winget` (untuk skenario spoofed
  S2..S5b). Skenario socket biasa (S1/S6/S7/S11..S13) jalan tanpa Npcap.
- Exe onefile mengekstrak dirinya ke folder sementara saat dijalankan — wajar
  bila start pertama sedikit lebih lambat.

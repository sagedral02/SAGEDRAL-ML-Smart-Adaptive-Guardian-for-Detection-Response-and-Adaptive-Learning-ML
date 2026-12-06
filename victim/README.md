# SAGEDRAL-ML — Victim (.exe portabel)

Mengubah `scripts/testing/victim_gui.py` menjadi satu berkas `.exe` yang bisa
dipindah ke laptop **Victim** Windows mana pun, tanpa perlu Python terpasang.

## Isi folder

| Berkas | Fungsi |
|--------|--------|
| `build.ps1` | Skrip build sekali-jalan (buat ikon + bungkus exe). |
| `victim_app.py` | Titik masuk exe: spawn PowerShell konfigurasi lalu buka GUI. |
| `victim_config.ps1` | Konfigurasi jaringan lab + firewall (jalan otomatis saat exe dibuka). |
| `make_icon.py` | Pembuat ikon `.ico`/`.png` dari `FECT.jpg`. |
| `dist/SAGEDRAL-Victim.exe` | **Hasil build** — inilah yang dipindah ke laptop victim. |

## Cara build (sekali, di laptop yang punya Python 3.8+)

```powershell
powershell -ExecutionPolicy Bypass -File victim\build.ps1
# atau build bersih:
powershell -ExecutionPolicy Bypass -File victim\build.ps1 -Clean
```

Hasilnya: `victim\dist\SAGEDRAL-Victim.exe`.

## Cara pakai (di laptop victim mana pun)

1. Salin `SAGEDRAL-Victim.exe` ke laptop victim.
2. Klik 2x → Windows minta **Administrator** (UAC) otomatis → **Ya**.
3. Sebuah jendela **PowerShell** terbuka otomatis: menata IP VLAN20, set profil
   jaringan Private, dan membuka firewall (ICMP + port web/decoy).
4. **Victim Console** (GUI) terbuka dengan ikon SAGEDRAL — klik **START VICTIM**.

## Catatan

- GUI victim **murni stdlib**, jadi tidak ada dependensi Python tambahan — exe
  jalan di laptop Windows mana pun tanpa install apa pun.
- Administrator diperlukan untuk bind port **:80** dan mengatur firewall.
- Exe onefile mengekstrak dirinya ke folder sementara saat dijalankan — wajar
  bila start pertama sedikit lebih lambat.

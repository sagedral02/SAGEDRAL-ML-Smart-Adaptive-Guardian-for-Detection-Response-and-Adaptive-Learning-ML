# Observer snapshots

Folder ini diisi otomatis oleh service **`sagedral-observer`**
(`scripts/sagedral_observer.sh`, unit `systemd/sagedral-observer.service`) yang
dipasang & diaktifkan oleh `scripts/install.sh` / `scripts/update.sh` di laptop
Linux.

Tiap cycle service menulis:

| Berkas | Di-commit? | Isi |
|---|---|---|
| `latest.md` | ✅ ya | Snapshot terbaru (verdict + tabel per-cek + layer-fault). **Baca ini.** |
| `latest.json` | ✅ ya | Snapshot terbaru versi mesin. |
| `observer.log` | ❌ (gitignore) | Log bergulir lengkap semua cycle (dibatasi `MAXBYTES`). |
| `observer.jsonl` | ❌ (gitignore) | Satu objek JSON per-cycle (histori). |

**Alur baca-hasil lintas-laptop:**
1. Service menulis `latest.md`/`latest.json` di sini (otomatis, tiap `INTERVAL` detik).
2. Di laptop Linux: `git add testing-reports/observer/latest.* && git commit -m "obs: snapshot" && git push`.
3. Di sini (laptop lain): `git pull` → buka `latest.md` untuk tahu kondisi & lapisan yang bermasalah.

Config service via `/etc/sagedral/observer.env` (lihat peskiza.md §20.3).

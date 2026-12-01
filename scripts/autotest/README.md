# Autotest runner (testing + debugging tanpa komunikasi antar-agent)

`autotest.py` menjalankan semua cek yang bisa jalan di mesin ini (Linux, Windows, atau VM),
lalu menulis hasilnya ke `testing-reports/` di repo. Dengan `--push` folder itu di-commit
dan di-push, jadi mesin/agent lain cukup `git pull` lalu baca **`testing-reports/GAPS.log`**.

## Apa yang dicek

| Stage | Isi | Butuh |
|---|---|---|
| env | dependency Python bisa di-import | venv |
| compile | `compileall` semua kode | - |
| pytest | seluruh test suite; tiap test gagal = 1 gap `TEST-xxx` | pytest |
| checklist | audit statis item peskiza.md §14.4/§17/§18.B terhadap kode | - |
| offline-eval | `eval_all_classes.py` (recall Botnet/Infiltration vs target) | `--dataset` atau env `SAGEDRAL_DATASET` |
| log-scan | ERROR/Traceback/CRITICAL/port-bentrok di `sagedral-ml.log` & `sagedral_full_debug.log` | - |
| system | `/healthz`, `systemctl is-active sagedral-ml`, tabel nft | Linux, `--url`, root untuk nft |
| ui-build | `npm run build` dashboard | `--ui` + Node |

## Output (`testing-reports/`)

- `GAPS.log` — satu baris per kekurangan, urut prioritas. **Ini yang dibaca dev.**
- `latest.md` / `latest.json` — laporan lengkap run terakhir.
- `history.jsonl` — ringkasan tiap run (tren jumlah gap).
- `pytest.txt` — output pytest bila ada yang gagal (tidak di-commit).

Exit code `0` = tidak ada gap, `1` = ada gap / stage gagal.

## Menjalankan

Sekali jalan:
```bash
python scripts/autotest/autotest.py                    # tulis laporan saja
python scripts/autotest/autotest.py --push --ui --url http://127.0.0.1:8000
```

Background di Linux/VM (watch origin → pull → test → push laporan):
```bash
bash scripts/autotest/run_autotest.sh start            # nohup daemon
bash scripts/autotest/run_autotest.sh status | stop | log
sudo bash scripts/autotest/run_autotest.sh install-service   # systemd, auto-start saat boot
# opsi tambahan lewat env: AUTOTEST_INTERVAL=300 AUTOTEST_EXTRA="--ui --url http://127.0.0.1:8000"
```

Background di Windows:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\autotest\run_autotest.ps1 start          # proses tersembunyi
powershell -ExecutionPolicy Bypass -File scripts\autotest\run_autotest.ps1 install-task   # Task Scheduler saat logon
powershell -ExecutionPolicy Bypass -File scripts\autotest\run_autotest.ps1 status | stop | remove-task
```

## WSL (Windows) sebagai mesin uji

1. Di Ubuntu WSL (systemd aktif): `sudo bash install.sh` — satu perintah, termasuk PostgreSQL & Python 3.12 privat bila Python sistem 3.14+.
2. Venv dev untuk test (sekali): `/opt/sagedral-ml/python/cpython-3.12-linux-x86_64-gnu/bin/python3.12 -m venv venv && venv/bin/pip install -r requirements.txt -e ".[dev,postgres]"`
3. Runner: `sudo env AUTOTEST_PUSH=0 AUTOTEST_EXTRA="--url http://127.0.0.1:8000" bash scripts/autotest/run_autotest.sh install-service`
   (`AUTOTEST_PUSH=0` = hanya tulis `testing-reports/` lokal; hapus untuk ikut push.)
4. WSL mati sendiri saat idle. Di Windows: `[general] instanceIdleTimeout=-1` di `%UserProfile%\.wslconfig`, dan untuk Windows 10:
   `powershell -ExecutionPolicy Bypass -File scripts\autotest\wsl_keepalive.ps1 install-task` (proses keep-alive saat logon).

## Perilaku git (aman)

- `--watch` hanya `pull --ff-only` bila working tree bersih; ada perubahan lokal = pull dilewati.
- `--push` hanya meng-commit `testing-reports/`. Rebase sebelum push hanya bila tree bersih;
  bila push ditolak, laporan tetap ter-commit lokal dan alasan dicatat di output.
- Butuh kredensial git yang sudah tersimpan (SSH key / credential helper) di mesin runner.

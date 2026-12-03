# Laporan autotest

- Waktu: 2026-12-03T14:09:46  (durasi 227s)
- Host: HILUX-PC / Linux 6.18.58.1-microsoft-standard-WSL2  | Branch: main  | Commit: c35d5da
- Gap terbuka: **0**  | Stage gagal: **0**

## Stage

| Stage | Status | Detik | Detail |
|---|---|---|---|
| env | PASS | 25.1 | python=/home/hp/SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/venv/bin/python (3.12.16) all core deps importable |
| compile | PASS | 3.5 | compileall OK |
| pytest | PASS | 195.9 |  / -- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html / 299 passed, 9 warnings in 192.74s (0:03:12) |
| checklist | PASS | 0.1 | 20/20 item terpenuhi; 0 belum |
| offline-eval | SKIP | 0.0 | set --dataset atau env SAGEDRAL_DATASET (folder CSV CICIDS) untuk evaluasi 9 kelas |
| log-scan | PASS | 0.0 | log repo dipindai (3 MB terakhir) |
| system | PASS | 0.2 | healthz 200: {"ok":true,"unhealthy_modules":[]}; systemd sagedral-ml=active |

## Gap (urut prioritas)

Tidak ada gap.

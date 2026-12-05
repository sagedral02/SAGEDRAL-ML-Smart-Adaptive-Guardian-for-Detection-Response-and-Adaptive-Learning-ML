# Laporan autotest

- Waktu: 2026-12-05T20:16:43  (durasi 122s)
- Host: HILUX-PC / Linux 6.18.58.1-microsoft-standard-WSL2  | Branch: main  | Commit: 1cabbd2
- Gap terbuka: **0**  | Stage gagal: **0**

## Stage

| Stage | Status | Detik | Detail |
|---|---|---|---|
| env | PASS | 4.5 | python=/home/hp/SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/venv/bin/python (3.12.16) all core deps importable |
| compile | PASS | 0.1 | compileall OK |
| pytest | PASS | 117.8 |  / -- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html / 299 passed, 9 warnings in 115.24s (0:01:55) |
| checklist | PASS | 0.0 | 20/20 item terpenuhi; 0 belum |
| offline-eval | SKIP | 0.0 | set --dataset atau env SAGEDRAL_DATASET (folder CSV CICIDS) untuk evaluasi 9 kelas |
| log-scan | PASS | 0.0 | log repo dipindai (3 MB terakhir) |
| system | PASS | 0.0 | healthz 200: {"ok":true,"unhealthy_modules":[]}; systemd sagedral-ml=active |

## Gap (urut prioritas)

Tidak ada gap.

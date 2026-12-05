# Laporan autotest

- Waktu: 2026-12-05T20:12:34  (durasi 134s)
- Host: HILUX-PC / Linux 6.18.58.1-microsoft-standard-WSL2  | Branch: main  | Commit: c50ede8
- Gap terbuka: **0**  | Stage gagal: **0**

## Stage

| Stage | Status | Detik | Detail |
|---|---|---|---|
| env | PASS | 5.4 | python=/home/hp/SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/venv/bin/python (3.12.16) all core deps importable |
| compile | PASS | 0.1 | compileall OK |
| pytest | PASS | 128.3 |  / -- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html / 299 passed, 10 warnings in 125.54s (0:02:05) |
| checklist | PASS | 0.0 | 20/20 item terpenuhi; 0 belum |
| offline-eval | SKIP | 0.0 | set --dataset atau env SAGEDRAL_DATASET (folder CSV CICIDS) untuk evaluasi 9 kelas |
| log-scan | PASS | 0.0 | log repo dipindai (3 MB terakhir) |
| system | PASS | 0.0 | healthz 200: {"ok":true,"unhealthy_modules":[]}; systemd sagedral-ml=active |

## Gap (urut prioritas)

Tidak ada gap.

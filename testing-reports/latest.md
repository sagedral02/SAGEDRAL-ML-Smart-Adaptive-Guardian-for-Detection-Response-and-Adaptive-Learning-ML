# Laporan autotest

- Waktu: 2026-12-01T16:06:08  (durasi 5s)
- Host: HILUX-PC / Linux 6.18.58.1-microsoft-standard-WSL2  | Branch: main  | Commit: 76e68ba
- Gap terbuka: **1**  | Stage gagal: **1**

## Stage

| Stage | Status | Detik | Detail |
|---|---|---|---|
| env | PASS | 3.9 | python=/home/hp/SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/venv/bin/python (3.12.16) all core deps importable |
| compile | PASS | 0.2 | compileall OK |
| pytest | FAIL | 0.7 |     with open(_TEST_CFG_PATH, "wb") as f: /          ^^^^^^^^^^^^^^^^^^^^^^^^^^ / E   PermissionError: [Errno 13] Permission denied: '/tmp/sagedral-pytest-config.toml' |
| checklist | PASS | 0.0 | 20/20 item terpenuhi; 0 belum |
| offline-eval | SKIP | 0.0 | set --dataset atau env SAGEDRAL_DATASET (folder CSV CICIDS) untuk evaluasi 9 kelas |
| log-scan | PASS | 0.0 | log repo dipindai (3 MB terakhir) |
| system | PASS | 0.0 | healthz 200: {"ok":true,"unhealthy_modules":[]}; systemd sagedral-ml=active |

## Gap (urut prioritas)

- **[high] TEST-000** pytest gagal (tidak terparse)  
  - bukti: `ImportError while loading conftest '/home/hp/SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/tests/conftest.py'.`
  - saran: lihat testing-reports/pytest.txt

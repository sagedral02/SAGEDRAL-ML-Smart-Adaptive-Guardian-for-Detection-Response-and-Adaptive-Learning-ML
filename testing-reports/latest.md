# Laporan autotest

- Waktu: 2026-12-01T09:18:42  (durasi 165s)
- Host: HILUX-PC / Windows 10  | Branch: main  | Commit: 1239e2b (dirty)
- Gap terbuka: **1**  | Stage gagal: **1**

## Stage

| Stage | Status | Detik | Detail |
|---|---|---|---|
| env | PASS | 8.2 | python=C:\Users\HP\Hercio\SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML\venv\Scripts\python.exe (3.12.10) all core deps importable |
| compile | PASS | 4.3 | compileall OK |
| pytest | FAIL | 136.7 | =========================== short test summary info =========================== / FAILED tests/test_dataset_endpoints.py::test_upload_rejects_bad_input - asser... / 1 failed, 266 passed, 9 warnings in 132.58s (0:02:12) |
| checklist | PASS | 0.0 | 20/20 item terpenuhi; 0 belum |
| offline-eval | SKIP | 0.0 | set --dataset atau env SAGEDRAL_DATASET (folder CSV CICIDS) untuk evaluasi 9 kelas |
| log-scan | PASS | 0.1 | log repo dipindai (3 MB terakhir) |
| system | PASS | 0.2 | Windows: cek service/nftables dilewati (hanya Linux) |
| ui-build | PASS | 15.6 | [2m../static/[22m[32mindex.html                 [39m[1m[2m  0.66 kB[22m[1m[22m[2m │ gzip:   0.36 kB[22m / [2m../static/[22m[35massets/index-DAUE_lNW.css  [39m[1m[2m 23.51 kB[22m[1m[22m[2m │ gzip:   5.27 kB[22m / [2m../static/[22m[36massets/react-09r0JwNi.js   [39m[1m[2m16 |

## Gap (urut prioritas)

- **[high] TEST-001** Test gagal: tests/test_dataset_endpoints.py::test_upload_rejects_bad_input  
  - bukti: `asser...`
  - saran: jalankan test ini secara lokal dan perbaiki

#!/bin/bash
# ==============================================================================
# SAGEDRAL-ML — RESET DATA (mulai dari nol untuk training ulang)
#
#   sudo bash scripts/reset_data.sh            # tanya konfirmasi, lalu hapus
#   sudo bash scripts/reset_data.sh --dry-run  # hanya tampilkan yang akan dihapus
#   sudo bash scripts/reset_data.sh --alerts-only  # HANYA hapus alert (+feedback); model,
#                                                  # dataset, kampanye, blokir, akun tetap
#
# DIHAPUS : semua isi DB (alert, blocked IP, event, audit, statistik, feedback,
#           rule kustom, riwayat config), SEMUA versi model, semua dataset
#           (upload dashboard, MachineLearningCVE, baseline CSV), data kampanye
#           training (+ token kampanye -> token baru dibuat otomatis), dan isi
#           nftables blocklist.
# DIPERTAHANKAN : akun login dashboard (tabel users), /etc/sagedral/*.
#
# Setelah reset: tahap ML NONAKTIF (tanpa model sintetis; signature + behaviour
# tetap jalan) sampai Anda upload CICIDS2017 + CICIDS2018 di dashboard dan Train.
# ==============================================================================
set -uo pipefail

[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo."; exit 1; }
DRY=0; [[ "${1:-}" == "--dry-run" ]] && DRY=1
ALERTS_ONLY=0; [[ "${1:-}" == "--alerts-only" ]] && ALERTS_ONLY=1

SVC=sagedral-ml
SVC_USER="$(systemctl show -p User --value "$SVC" 2>/dev/null)"; SVC_USER="${SVC_USER:-sagedral}"
CFG="$(systemctl show -p Environment --value "$SVC" 2>/dev/null | tr ' ' '\n' | sed -n 's/^SAGEDRAL_CONFIG_PATH=//p')"
CFG="${CFG:-/etc/sagedral/config.toml}"
PY=/opt/sagedral-ml/venv/bin/python
[[ -x "$PY" ]] || PY="$(command -v python3)"

run_reset() {  # sebagai user service agar kepemilikan berkas tetap benar
    sudo -u "$SVC_USER" env SAGEDRAL_CONFIG_PATH="$CFG" HOME=/var/lib/sagedral-ml \
        "$PY" -m sagedral_ml.scripts.reset_data "$@"
}

if [[ $DRY -eq 1 ]]; then
    run_reset --dry-run
    exit $?
fi

if [[ $ALERTS_ONLY -eq 1 ]]; then
    run_reset --alerts-only --dry-run || exit 1
    read -r -p "Hapus SEMUA alert di atas? Ketik HAPUS: " ans
    [[ "$ans" == "HAPUS" ]] || { echo "Dibatalkan."; exit 1; }
    run_reset --alerts-only --yes; rc=$?
    [[ $rc -eq 0 ]] && echo "Selesai. Muat ulang dashboard (Ctrl+F5); lonceng notifikasi ikut kosong."
    exit $rc
fi

echo "== Pratinjau =="
run_reset --dry-run || exit 1
echo
echo "PERINGATAN: data di atas akan DIHAPUS PERMANEN (akun login tetap)."
read -r -p "Ketik HAPUS untuk melanjutkan: " ans
[[ "$ans" == "HAPUS" ]] || { echo "Dibatalkan."; exit 1; }

echo "== Stop service =="
systemctl stop "$SVC" || true

echo "== Hapus data =="
run_reset --yes; rc=$?

echo "== Kosongkan nftables blocklist =="
nft flush set inet sagedral blocklist 2>/dev/null && echo "  blocklist dikosongkan" || echo "  (set inet sagedral blocklist belum ada — dilewati)"

echo "== Start service =="
systemctl start "$SVC" && sleep 3
systemctl is-active --quiet "$SVC" && echo "  $SVC aktif (ML nonaktif sampai training pertama)" \
    || echo "  [!] $SVC gagal start — cek: journalctl -u $SVC -n 50"

cat <<'EOF'

LANGKAH BERIKUTNYA
  1. Dashboard -> Model -> Dataset: upload ZIP CICIDS2017 dan CICIDS2018, lalu Train
     (jangan restart service selama training berjalan).
  2. Token kampanye baru untuk Attacker GUI:  sudo sagedral-ml campaign token
  3. Attacker GUI -> tab "Kampanye": isi URL + token, pilih durasi & kelas, Mulai.
     Model otomatis di-retrain tiap 24 jam dengan lalu lintas lab yang terlabel.
EOF
exit $rc

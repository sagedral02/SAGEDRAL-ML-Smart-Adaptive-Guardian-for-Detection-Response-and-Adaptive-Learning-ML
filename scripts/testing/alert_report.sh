#!/bin/bash
# Rincian alert (read-only) untuk satu IP -> testing-reports/alerts-<ip>.md
#   sudo bash scripts/testing/alert_report.sh 10.10.10.2 [jam=24]
# Membaca DB sebagai user service (tanpa mengubah apa pun); berkas hasil
# dimiliki user yang memanggil sudo agar bisa di-commit / dibaca.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo."; exit 1; }
IP="${1:?pakai: sudo bash $0 <ip> [jam]}"; HOURS="${2:-24}"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SVC_USER="$(systemctl show -p User --value sagedral-ml 2>/dev/null)"; SVC_USER="${SVC_USER:-sagedral}"
CFG="$(systemctl show -p Environment --value sagedral-ml 2>/dev/null | tr ' ' '\n' | sed -n 's/^SAGEDRAL_CONFIG_PATH=//p')"
PY=/opt/sagedral-ml/venv/bin/python; [[ -x "$PY" ]] || PY="$(command -v python3)"
OUT="${PROJECT_DIR}/testing-reports/alerts-${IP//[^0-9A-Za-z.:-]/_}.md"
# The service user cannot read the repo under /home: run a temp copy of the script.
TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
install -m 0644 "${PROJECT_DIR}/sagedral_ml/scripts/alert_report.py" "$TMPD/alert_report.py"; chmod 0755 "$TMPD"
sudo -u "$SVC_USER" env SAGEDRAL_CONFIG_PATH="${CFG:-/etc/sagedral/config.toml}" HOME=/var/lib/sagedral-ml \
    "$PY" "$TMPD/alert_report.py" --ip "$IP" --hours "$HOURS" > "$OUT"
[[ -n "${SUDO_USER:-}" ]] && chown "$SUDO_USER":"$SUDO_USER" "$OUT"
echo "Laporan: $OUT"
head -40 "$OUT"

#!/usr/bin/env bash
# ==============================================================================
# Pasang/aktifkan service sagedral-observer (dipanggil oleh install.sh & update.sh).
# Idempoten. Observer menulis snapshot ke FOLDER REPO (testing-reports/observer/)
# supaya tinggal commit & push, lalu dibaca dari laptop lain.
#
#   sudo bash scripts/install_observer.sh [PROJECT_DIR]
#
# PROJECT_DIR = root repo git tempat snapshot ditulis (default: parent skrip ini).
# ==============================================================================
set -uo pipefail

PROJECT_DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
INSTALL_ROOT="${INSTALL_ROOT:-/opt/sagedral-ml}"
SCRIPT_DST="${INSTALL_ROOT}/scripts/sagedral_observer.sh"
ENV_FILE=/etc/sagedral/observer.env
UNIT=/etc/systemd/system/sagedral-observer.service
REPO_OWNER="${SUDO_USER:-root}"

say() { echo "[observer] $*"; }

[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo." >&2; exit 1; }

# --- auto-deteksi interface (boleh override lewat env saat memanggil) ---
WAN="${WAN:-auto}"   # auto = ikuti rute default (modem / hotspot)
LAN="${LAN:-$(ls /sys/class/net 2>/dev/null | grep -m1 '^enx' || true)}"
LAN="${LAN:-enxc8}"
VIF88="${VIF88:-vlan88}"
VIF20="${VIF20:-vlan20}"
VICTIM_IP="${VICTIM_IP:-192.168.20.50}"
ROUTER_IP="${ROUTER_IP:-10.10.10.2}"
INTERVAL="${INTERVAL:-15}"

# --- salin skrip ke lokasi stabil (dipakai ExecStart unit) ---
install -d "${INSTALL_ROOT}/scripts"
install -m 0755 "${PROJECT_DIR}/scripts/sagedral_observer.sh" "${SCRIPT_DST}"
say "skrip -> ${SCRIPT_DST}"

# --- folder output di dalam repo ---
install -d -o "${REPO_OWNER}" "${PROJECT_DIR}/testing-reports/observer" 2>/dev/null \
    || mkdir -p "${PROJECT_DIR}/testing-reports/observer"

# --- tulis env file (tidak menimpa nilai yang sudah diubah manual bila ada) ---
install -d /etc/sagedral
cat > "${ENV_FILE}" <<EOF
# Dibuat oleh scripts/install_observer.sh — konfigurasi sagedral-observer.
# Edit sesuai kebutuhan lalu: sudo systemctl restart sagedral-observer
INTERVAL=${INTERVAL}
WAN=${WAN}
LAN=${LAN}
VIF88=${VIF88}
VIF20=${VIF20}
VICTIM_IP=${VICTIM_IP}
ROUTER_IP=${ROUTER_IP}
# Snapshot ditulis ke dalam repo ini (latest.md/json di-commit, log bergulir di-gitignore):
REPO_DIR=${PROJECT_DIR}
REPO_OWNER=${REPO_OWNER}
EOF
say "env   -> ${ENV_FILE} (REPO_DIR=${PROJECT_DIR})"

# --- pasang unit & aktifkan ---
cp "${PROJECT_DIR}/systemd/sagedral-observer.service" "${UNIT}"

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable sagedral-observer >/dev/null 2>&1 || true
    systemctl restart sagedral-observer || say "WARN: gagal start (journalctl -u sagedral-observer)"
    say "service aktif: $(systemctl is-active sagedral-observer 2>/dev/null)"
    say "snapshot akan muncul di ${PROJECT_DIR}/testing-reports/observer/latest.md"
else
    say "systemd tidak terdeteksi (WSL/container). Jalankan manual bila perlu:"
    say "  sudo REPO_DIR=${PROJECT_DIR} bash ${SCRIPT_DST}"
fi

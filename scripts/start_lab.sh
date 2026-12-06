#!/usr/bin/env bash
# ============================================================================
# SAGEDRAL-ML -- START LAB (satu perintah, tanpa ketik sudo/env/flag)
# ----------------------------------------------------------------------------
# Jalankan di laptop LINUX:
#     bash scripts/start_lab.sh
# (atau: chmod +x scripts/start_lab.sh  lalu  ./scripts/start_lab.sh)
#
# Skrip ini mengurus sendiri:
#   * naik ke root via sudo (Anda hanya memasukkan password sekali, tak mengetik 'sudo').
#   * konfigurasi Linux VLAN + NAT + forwarding + DHCP reservasi IP TETAP
#     (attacker 192.168.88.10, victim 192.168.20.50).
#   * konfigurasi MikroTik VLAN via API lewat trunk mgmt 10.10.10.2 (Linux TIDAK
#     pakai Wi-Fi; user admin, password KOSONG). wlan1 TIDAK diubah (skip-wifi)
#     agar PERANGKAT ADMIN yang terhubung ke Wi-Fi SAGEDRAL-ADMIN tak terputus.
#   * restart service sagedral-ml + observer, lalu cek kesiapan.
#
# Opsional (tak wajib): beri MAC bila ingin pin reservasi sekali jalan:
#     ATTACKER_MAC=aa:bb:.. VICTIM_MAC=cc:dd:.. bash scripts/start_lab.sh
# Set ulang Wi-Fi admin (hanya jika perlu): MIKROTIK_WIFI_PSK='psk' bash scripts/start_lab.sh
# Lewati MikroTik (sudah dikonfigurasi): NO_MIKROTIK=1 bash scripts/start_lab.sh
# ============================================================================
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --- naik ke root bila belum (sudo minta password sekali; Anda tak mengetik 'sudo') ---
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "[*] Membutuhkan hak root -> memakai sudo (masukkan password bila diminta)."
    exec sudo \
        MIKROTIK_PASSWORD="${MIKROTIK_PASSWORD-}" \
        MIKROTIK_WIFI_PSK="${MIKROTIK_WIFI_PSK-}" \
        ATTACKER_MAC="${ATTACKER_MAC-}" \
        VICTIM_MAC="${VICTIM_MAC-}" \
        NO_MIKROTIK="${NO_MIKROTIK-}" \
        SSH_LAB_USER="${SSH_LAB_USER-}" \
        ATTACKER_SSH_PUBKEY="${ATTACKER_SSH_PUBKEY-}" \
        bash "$0" "$@"
fi

# --- sudah root: siapkan default lalu jalankan lab_prepare ---
# MIKROTIK_PASSWORD harus "diset" (boleh kosong) agar langkah MikroTik dipicu.
if [[ -z "${NO_MIKROTIK:-}" ]]; then
    export MIKROTIK_PASSWORD="${MIKROTIK_PASSWORD-}"   # kosong = login admin tanpa password
    # Tanpa MIKROTIK_WIFI_PSK -> mikrotik_setup auto --skip-wifi (wlan1 tak disentuh).
    [[ -n "${MIKROTIK_WIFI_PSK:-}" ]] && export MIKROTIK_WIFI_PSK
else
    unset MIKROTIK_PASSWORD 2>/dev/null || true       # lewati konfigurasi MikroTik
    echo "[i] NO_MIKROTIK=1 -> konfigurasi MikroTik dilewati."
fi
[[ -n "${ATTACKER_MAC:-}" ]] && export ATTACKER_MAC
[[ -n "${VICTIM_MAC:-}" ]] && export VICTIM_MAC

echo "[*] Menjalankan konfigurasi lab (Linux + MikroTik + IP tetap)..."
exec bash "$DIR/testing/lab_prepare.sh" up

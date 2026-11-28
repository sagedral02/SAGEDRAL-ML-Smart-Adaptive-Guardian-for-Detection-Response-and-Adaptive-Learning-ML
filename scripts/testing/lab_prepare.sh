#!/bin/bash
# ==============================================================================
# SAGEDRAL-ML Lab Preparation (Desain R2, peskiza.md FASE 1 + FASE 4)
# Menyiapkan laptop Linux sebagai gateway inline + AP victim, idempoten.
#
#   sudo bash scripts/testing/lab_prepare.sh check   # hanya cek kesiapan (default)
#   sudo bash scripts/testing/lab_prepare.sh up      # terapkan konfigurasi lab
#
# Variabel (override via env):
#   WAN=enp1s0            uplink ke modem
#   LAN=<auto enx*>       dongle USB ke MikroTik ether1
#   WLAN=<auto wl*>       Wi-Fi untuk AP victim
#   SSID=SAGEDRAL-VICTIM  LAB_AP_PSK=<auto>  (disimpan di /etc/sagedral/lab-ap.psk, 0600)
#   VICTIM_MAC=aa:bb:..   reservasi DHCP victim -> 192.168.20.50 (disimpan di /etc/sagedral/lab-victim.mac)
#
# Catatan: SAGEDRAL-ML TIDAK memakai NFQUEUE. Blocking dilakukan lewat set
# nftables `inet sagedral` (input+forward). Jangan pasang rule -j NFQUEUE.
# ==============================================================================
set -uo pipefail

ACTION="${1:-check}"
WAN="${WAN:-enp1s0}"
LAN="${LAN:-$(ls /sys/class/net | grep -m1 '^enx' || true)}"
WLAN="${WLAN:-$(ls /sys/class/net | grep -m1 '^wl' || true)}"
SSID="${SSID:-SAGEDRAL-VICTIM}"
LAN_IP=10.10.10.1/24; MIKROTIK_IP=10.10.10.2; ATTACKER_NET=192.168.88.0/24
VICTIM_GW=192.168.20.1; VICTIM_NET=192.168.20.0/24
PSK_FILE=/etc/sagedral/lab-ap.psk
VICTIM_IP=192.168.20.50; VICTIM_MAC_FILE=/etc/sagedral/lab-victim.mac
CHAIN=SAGEDRAL-LAB

G='\033[0;32m'; Y='\033[1;33m'; R='\033[0;31m'; N='\033[0m'
ok()   { echo -e "  ${G}[OK]${N}   $1"; }
bad()  { echo -e "  ${R}[FAIL]${N} $1"; FAILS=$((FAILS+1)); }
warn() { echo -e "  ${Y}[WARN]${N} $1"; }
step() { echo -e "\n${G}==>${N} $1"; }
FAILS=0

[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo."; exit 1; }
[[ "${ACTION}" =~ ^(check|up)$ ]] || { sed -n '2,17p' "$0"; exit 2; }

# ------------------------------------------------------------------ apply
if [[ "${ACTION}" == "up" ]]; then
    step "Paket hostapd / iw / dnsmasq"
    MISSING=()
    for p in hostapd iw dnsmasq; do command -v "$p" >/dev/null || MISSING+=("$p"); done
    if [[ ${#MISSING[@]} -gt 0 ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${MISSING[@]}" \
            || warn "Install ${MISSING[*]} gagal (cek internet enp1s0)."
    fi

    step "IP forwarding"
    sysctl -qw net.ipv4.ip_forward=1
    echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-sagedral.conf

    step "LAN ${LAN:-<tidak ada>} -> MikroTik"
    if [[ -n "${LAN}" && -e "/sys/class/net/${LAN}" ]]; then
        if command -v nmcli >/dev/null; then
            # Profil statis NM (autoconnect) supaya IP + route balik dipasang ULANG
            # otomatis saat dongle USB putus-sambung / re-enumerate (F-007).
            MAC="$(cat "/sys/class/net/${LAN}/address" 2>/dev/null)"
            if ! nmcli -g connection.id connection show sagedral-lan >/dev/null 2>&1; then
                nmcli connection add type ethernet con-name sagedral-lan ifname "${LAN}" \
                    ipv4.method manual ipv4.addresses "${LAN_IP}" ipv6.method link-local \
                    connection.autoconnect yes connection.autoconnect-priority 100 \
                    ${MAC:+802-3-ethernet.mac-address "${MAC}"} >/dev/null 2>&1
            fi
            nmcli connection modify sagedral-lan ipv4.method manual ipv4.addresses "${LAN_IP}" \
                connection.interface-name "${LAN}" ipv4.routes "${ATTACKER_NET} ${MIKROTIK_IP}" \
                connection.autoconnect yes >/dev/null 2>&1
            nmcli device set "${LAN}" managed yes >/dev/null 2>&1
            nmcli connection up sagedral-lan >/dev/null 2>&1 \
                || { ip addr replace "${LAN_IP}" dev "${LAN}"; ip link set "${LAN}" up; ip route replace "${ATTACKER_NET}" via "${MIKROTIK_IP}" dev "${LAN}"; }
        else
            ip addr replace "${LAN_IP}" dev "${LAN}"
            ip link set "${LAN}" up
            ip route replace "${ATTACKER_NET}" via "${MIKROTIK_IP}" dev "${LAN}"
        fi
    else
        warn "Dongle LAN tidak terdeteksi — colok ulang dongle USB lalu jalankan 'up' lagi."
    fi

    step "AP victim ${WLAN:-<tidak ada>}"
    if [[ -n "${WLAN}" ]]; then
        command -v nmcli >/dev/null && nmcli dev set "${WLAN}" managed no 2>/dev/null
        rfkill unblock wifi 2>/dev/null || true
        ip addr flush dev "${WLAN}"
        ip addr add "${VICTIM_GW}/24" dev "${WLAN}"
        ip link set "${WLAN}" up

        if [[ -n "${LAB_AP_PSK:-}" ]]; then
            install -m 0600 /dev/null "${PSK_FILE}"; printf '%s\n' "${LAB_AP_PSK}" > "${PSK_FILE}"
        elif [[ ! -s "${PSK_FILE}" ]]; then
            install -m 0600 /dev/null "${PSK_FILE}"
            tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16 > "${PSK_FILE}"; echo >> "${PSK_FILE}"
        fi
        PSK="$(head -1 "${PSK_FILE}")"

        install -d /etc/hostapd
        umask 077
        cat > /etc/hostapd/hostapd.conf <<EOF
# Dibuat oleh scripts/testing/lab_prepare.sh — jangan commit file ini
interface=${WLAN}
driver=nl80211
ssid=${SSID}
hw_mode=g
channel=6
wmm_enabled=1
auth_algs=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=${PSK}
EOF
        umask 022
        [[ -f /etc/default/hostapd ]] && sed -i 's|^#\?DAEMON_CONF=.*|DAEMON_CONF="/etc/hostapd/hostapd.conf"|' /etc/default/hostapd
        systemctl unmask hostapd 2>/dev/null; systemctl enable hostapd -q 2>/dev/null
        systemctl restart hostapd || warn "hostapd gagal start (journalctl -u hostapd)."

        # Config lama menjalankan DHCP di WAN (jaringan rumah!) — matikan.
        # dnsmasq membaca SEMUA file di /etc/dnsmasq.d (termasuk *.disabled),
        # jadi config lama dipindah keluar folder.
        for f in /etc/dnsmasq.d/sagedral-lab.conf /etc/dnsmasq.d/sagedral-lab.conf.disabled; do
            [[ -f "$f" ]] && mv "$f" /etc/sagedral/dnsmasq-sagedral-lab.conf.old \
                && warn "Config lama $f dipindah ke /etc/sagedral/ (DHCP di ${WAN} berbahaya)."
        done
        cat > /etc/dnsmasq.d/sagedral-victim.conf <<EOF
# Dibuat oleh scripts/testing/lab_prepare.sh — DHCP hanya untuk AP victim
interface=${WLAN}
bind-interfaces
except-interface=lo
port=0
dhcp-range=192.168.20.50,192.168.20.200,255.255.255.0,12h
dhcp-option=3,${VICTIM_GW}
dhcp-option=6,8.8.8.8,1.1.1.1
EOF
        [[ -n "${VICTIM_MAC:-}" ]] && printf '%s\n' "${VICTIM_MAC,,}" > "${VICTIM_MAC_FILE}"
        if [[ -s "${VICTIM_MAC_FILE}" ]]; then
            VMAC="$(head -1 "${VICTIM_MAC_FILE}")"
            echo "dhcp-host=${VMAC},${VICTIM_IP},victim,infinite" >> /etc/dnsmasq.d/sagedral-victim.conf
            # Buang lease lama agar victim langsung dapat IP reservasi saat renew.
            sed -i "/ ${VMAC} /d" /var/lib/misc/dnsmasq.leases 2>/dev/null || true
        fi
        systemctl restart dnsmasq || warn "dnsmasq gagal start (journalctl -u dnsmasq)."
    else
        warn "Interface Wi-Fi tidak ditemukan."
    fi

    step "Firewall (NAT hanya -o ${WAN}, forward antar segmen)"
    # Hapus NAT ke LAN (merusak R2: IP asli hilang) & duplikat MASQUERADE WAN.
    [[ -n "${LAN}" ]] && while iptables -t nat -D POSTROUTING -o "${LAN}" -j MASQUERADE 2>/dev/null; do :; done
    while iptables -t nat -D POSTROUTING -o "${WAN}" -j MASQUERADE 2>/dev/null; do :; done
    iptables -t nat -A POSTROUTING -o "${WAN}" -j MASQUERADE
    # Chain khusus lab (policy FORWARD=DROP karena Docker).
    iptables -N "${CHAIN}" 2>/dev/null || iptables -F "${CHAIN}"
    iptables -A "${CHAIN}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    if [[ -n "${LAN}" ]]; then
        iptables -A "${CHAIN}" -i "${LAN}" -o "${WAN}" -j ACCEPT
        [[ -n "${WLAN}" ]] && iptables -A "${CHAIN}" -i "${LAN}" -o "${WLAN}" -j ACCEPT
        [[ -n "${WLAN}" ]] && iptables -A "${CHAIN}" -i "${WLAN}" -o "${LAN}" -j ACCEPT
    fi
    [[ -n "${WLAN}" ]] && iptables -A "${CHAIN}" -i "${WLAN}" -o "${WAN}" -j ACCEPT
    iptables -C FORWARD -j "${CHAIN}" 2>/dev/null || iptables -I FORWARD 1 -j "${CHAIN}"
    iptables -C INPUT -p tcp --dport 8000 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 8000 -j ACCEPT
fi

# ------------------------------------------------------------------ check
step "Cek kesiapan lab (R2)"
[[ "$(sysctl -n net.ipv4.ip_forward)" == "1" ]] && ok "ip_forward=1" || bad "ip_forward=0"
ip -4 addr show dev "${WAN}" 2>/dev/null | grep -q inet && ok "WAN ${WAN} punya IP" || bad "WAN ${WAN} tanpa IP"
if [[ -n "${LAN}" && -e "/sys/class/net/${LAN}" ]]; then
    ip -4 addr show dev "${LAN}" | grep -q "${LAN_IP%/*}" && ok "LAN ${LAN} = ${LAN_IP}" || bad "LAN ${LAN} belum ${LAN_IP}"
    ping -c2 -W1 "${MIKROTIK_IP}" >/dev/null 2>&1 && ok "ping MikroTik ${MIKROTIK_IP}" || bad "MikroTik ${MIKROTIK_IP} tidak reply"
    ip route | grep -q "^${ATTACKER_NET} via ${MIKROTIK_IP}" && ok "route ${ATTACKER_NET} via ${MIKROTIK_IP}" || bad "route ${ATTACKER_NET} belum ada"
else
    bad "Dongle LAN (enx*) tidak terdeteksi — colok ulang USB"
fi
if [[ -n "${WLAN}" ]]; then
    if command -v iw >/dev/null; then
        iw list 2>/dev/null | sed -n '/Supported interface modes/,/^\t[^\t]/p' | grep -q '\* AP$' \
            && ok "Wi-Fi ${WLAN} mendukung mode AP" || bad "Wi-Fi ${WLAN} TIDAK mendukung mode AP (pakai USB Wi-Fi)"
    else
        bad "iw belum terinstal"
    fi
    ip -4 addr show dev "${WLAN}" | grep -q "${VICTIM_GW}" && ok "${WLAN} = ${VICTIM_GW}/24" || bad "${WLAN} belum ${VICTIM_GW}/24"
else
    bad "Interface Wi-Fi tidak ada"
fi
systemctl is-active --quiet hostapd && ok "hostapd aktif (SSID ${SSID})" || bad "hostapd tidak aktif"
systemctl is-active --quiet dnsmasq && ok "dnsmasq aktif" || bad "dnsmasq tidak aktif"
if [[ -n "${WLAN}" ]] && command -v iw >/dev/null; then
    STA="$(iw dev "${WLAN}" station dump 2>/dev/null | grep -c '^Station')"
    [[ "${STA}" -gt 0 ]] && ok "victim terhubung ke AP (${STA} station)" || warn "belum ada victim yang konek ke AP"
    LEASE="$(awk -v ip="${VICTIM_IP}" '$3==ip {print $4" ("$2")"}' /var/lib/misc/dnsmasq.leases 2>/dev/null)"
    if [[ -n "${LEASE}" ]]; then ok "victim ${VICTIM_IP} = ${LEASE}"
    elif ping -c1 -W1 "${VICTIM_IP}" >/dev/null 2>&1; then ok "victim ${VICTIM_IP} reply (IP statis)"
    else warn "belum ada host di ${VICTIM_IP} (lease saat ini: $(awk '{printf "%s/%s ", $3, $4}' /var/lib/misc/dnsmasq.leases 2>/dev/null))"; fi
fi
WAN_DHCP="$(grep -lE "^interface=(${WAN}|${LAN:-__none__})$" /etc/dnsmasq.conf /etc/dnsmasq.d/* 2>/dev/null | tr '\n' ' ')"
[[ -n "${WAN_DHCP}" ]] && bad "dnsmasq dikonfigurasi di ${WAN}/${LAN}: ${WAN_DHCP}(rogue DHCP!)"
DHCP_IFS="$(ss -lunp 2>/dev/null | awk '/dnsmasq/ && /:67 /{print $4}' | tr '\n' ' ')"
[[ -n "${DHCP_IFS}" ]] && { [[ "${DHCP_IFS}" == *"%${WLAN}:67 " && $(wc -w <<<"${DHCP_IFS}") -eq 1 ]] \
    && ok "DHCP hanya di ${WLAN}" || bad "DHCP listen di: ${DHCP_IFS}"; }
[[ -n "${LAN}" ]] && iptables -t nat -C POSTROUTING -o "${LAN}" -j MASQUERADE 2>/dev/null \
    && bad "Ada MASQUERADE -o ${LAN} (IP asli attacker/victim hilang)"
iptables -C FORWARD -j "${CHAIN}" 2>/dev/null && ok "chain ${CHAIN} terpasang di FORWARD" || bad "chain ${CHAIN} belum terpasang"
iptables -S FORWARD | grep -q NFQUEUE && bad "Ada rule NFQUEUE di FORWARD — SAGEDRAL tidak punya consumer NFQUEUE, semua traffic ter-drop"
systemctl is-active --quiet sagedral-ml && ok "service sagedral-ml aktif" || bad "service sagedral-ml tidak aktif"
CAP_IF="$(sed -n 's/^interface *= *"\(.*\)".*/\1/p' /etc/sagedral/config.toml | head -1)"
[[ -n "${LAN}" && "${CAP_IF}" == "${LAN}" ]] && ok "capture.interface = ${CAP_IF}" || warn "capture.interface = '${CAP_IF}' (LAN terdeteksi: '${LAN}')"
BL="$(nft list set inet sagedral blocklist 2>/dev/null | grep -oE '(10\.10\.10\.[12]|192\.168\.(88|20)\.1)\b' | sort -u | tr '\n' ' ')"
[[ -n "${BL}" ]] && bad "IP infrastruktur ada di blocklist: ${BL}— unblock via dashboard/'sagedral-ml unblock'"

echo ""
if [[ ${FAILS} -eq 0 ]]; then echo -e "${G}Lab SIAP untuk testing.${N}"
else echo -e "${R}${FAILS} cek gagal.${N} Perbaiki lalu ulangi: sudo bash scripts/testing/lab_prepare.sh up"; fi
[[ "${ACTION}" == "up" && -s "${PSK_FILE}" ]] && echo "Password Wi-Fi ${SSID}: $(head -1 "${PSK_FILE}")  (tersimpan di ${PSK_FILE}, JANGAN commit)"
exit $(( FAILS > 0 ))

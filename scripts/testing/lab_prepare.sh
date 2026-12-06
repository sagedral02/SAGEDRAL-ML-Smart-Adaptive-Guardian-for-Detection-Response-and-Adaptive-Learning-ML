#!/bin/bash
# ==============================================================================
# SAGEDRAL-ML Lab Preparation — Desain VLAN Trunk (peskiza.md §1–§7)
# Menyiapkan laptop Linux: gateway inline + router antar-VLAN. Idempoten.
#
#   sudo bash scripts/testing/lab_prepare.sh check   # hanya cek kesiapan (default)
#   sudo bash scripts/testing/lab_prepare.sh up       # terapkan konfigurasi lab
#
# Sekali jalan `up` -> VLAN sub-interface, NAT, forwarding, DHCP dua VLAN,
# dan (bila ada) restart service sagedral-ml + observer => LANGSUNG SIAP UJI.
#
# Variabel (override via env):
#   WAN=auto                   uplink internet = interface rute default aktif
#                              (modem enp1s0, atau hotspot wlp2s0 bila modem mati); WAN=enp1s0 untuk memaksa
#   LAN=<auto enx*>            dongle USB = trunk ke MikroTik ether1
#   VIF88=vlan88 VIF20=vlan20  nama sub-interface VLAN (id 88 / id 20)
#   VICTIM_MAC=aa:bb:..        reservasi DHCP victim -> 192.168.20.50
#
# Catatan: SAGEDRAL-ML TIDAK memakai NFQUEUE. Blocking via set nftables
# `inet sagedral` (input+forward). Jangan pasang rule -j NFQUEUE.
# ==============================================================================
set -uo pipefail

ACTION="${1:-check}"
detect_wan() {  # interface rute default aktif (metric terkecil), bukan interface lab/docker
    ip -4 route show default 2>/dev/null | awk '{d="";m=0;for(i=1;i<=NF;i++){if($i=="dev")d=$(i+1);if($i=="metric")m=$(i+1)}; if(d!="")print m, d}' \
        | grep -Ev ' (vlan[0-9]+|enx[0-9a-f]+|br-[0-9a-f]+|docker[0-9]*|veth.*)$' | sort -n | awk 'NR==1{print $2}'
}
WAN="${WAN:-auto}"
if [[ "${WAN}" == "auto" ]]; then WAN="$(detect_wan)"; WAN="${WAN:-enp1s0}"; fi
LAN="${LAN:-$(ls /sys/class/net | grep -m1 '^enx' || true)}"
VIF88="${VIF88:-vlan88}"; VIF20="${VIF20:-vlan20}"
VLAN88_ID=88; VLAN20_ID=20
LAN_IP=10.10.10.1/24; MIKROTIK_IP=10.10.10.2
ATK_GW=192.168.88.1; ATK_NET=192.168.88.0/24
VIC_GW=192.168.20.1; VIC_NET=192.168.20.0/24
VICTIM_IP=192.168.20.50;   VICTIM_MAC_FILE=/etc/sagedral/lab-victim.mac
ATTACKER_IP=192.168.88.10; ATTACKER_MAC_FILE=/etc/sagedral/lab-attacker.mac
CHAIN=SAGEDRAL-LAB
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PUBKEY_DEFAULT_FILE="${PROJECT_DIR}/deploy/lab_attacker_ed25519.pub"
LAB_NOPASSWD_SUDO="${LAB_NOPASSWD_SUDO:-1}"

detect_lab_user() {
    local u="${SSH_LAB_USER:-}"
    if [[ -z "$u" ]]; then
        u="$(stat -c '%U' "${PROJECT_DIR}" 2>/dev/null || true)"
    fi
    if [[ -z "$u" || "$u" == "root" ]]; then
        u="${SUDO_USER:-}"
    fi
    if [[ -z "$u" || "$u" == "root" ]]; then
        u="$(awk -F: '$3>=1000 && $3<60000 {print $1; exit}' /etc/passwd 2>/dev/null || true)"
    fi
    echo "$u"
}
LAB_USER="$(detect_lab_user)"

G='\033[0;32m'; Y='\033[1;33m'; R='\033[0;31m'; N='\033[0m'
ok()   { echo -e "  ${G}[OK]${N}   $1"; }
bad()  { echo -e "  ${R}[FAIL]${N} $1"; FAILS=$((FAILS+1)); }
warn() { echo -e "  ${Y}[WARN]${N} $1"; }
step() { echo -e "\n${G}==>${N} $1"; }
FAILS=0

[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo."; exit 1; }
[[ "${ACTION}" =~ ^(check|up)$ ]] || { sed -n '2,20p' "$0"; exit 2; }

# ============================================================= APPLY
if [[ "${ACTION}" == "up" ]]; then
    step "Paket dnsmasq + 8021q"
    command -v dnsmasq >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dnsmasq \
        || warn "Install dnsmasq gagal (cek internet ${WAN})."
    modprobe 8021q 2>/dev/null || true

    step "IP forwarding"
    sysctl -qw net.ipv4.ip_forward=1
    echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-sagedral.conf

    # ---- Matikan AP Wi-Fi victim lama (desain lama) bila masih ada ----
    if systemctl is-active --quiet hostapd 2>/dev/null; then
        systemctl disable --now hostapd 2>/dev/null || true
        warn "hostapd (AP victim lama) dimatikan — victim kini kabel ke ether3."
    fi
    [[ -f /etc/dnsmasq.d/sagedral-victim.conf ]] && rm -f /etc/dnsmasq.d/sagedral-victim.conf

    step "Mgmt trunk ${LAN:-<tidak ada>} = ${LAN_IP} (untagged)"
    if [[ -n "${LAN}" && -e "/sys/class/net/${LAN}" ]]; then
        if command -v nmcli >/dev/null; then
            MAC="$(cat "/sys/class/net/${LAN}/address" 2>/dev/null)"
            # Profil statis mgmt (autoconnect) agar IP dipasang ULANG saat dongle
            # re-enumerate (F-007). TANPA route 88 lama (kini connected via VLAN).
            if ! nmcli -g connection.id connection show sagedral-lan >/dev/null 2>&1; then
                nmcli connection add type ethernet con-name sagedral-lan ifname "${LAN}" \
                    ipv4.method manual ipv4.addresses "${LAN_IP}" ipv6.method link-local \
                    connection.autoconnect yes connection.autoconnect-priority 100 \
                    ${MAC:+802-3-ethernet.mac-address "${MAC}"} >/dev/null 2>&1
            fi
            nmcli connection modify sagedral-lan ipv4.method manual ipv4.addresses "${LAN_IP}" \
                ipv4.routes "" connection.interface-name "${LAN}" connection.autoconnect yes >/dev/null 2>&1
            nmcli device set "${LAN}" managed yes >/dev/null 2>&1
            nmcli connection up sagedral-lan >/dev/null 2>&1 \
                || { ip addr replace "${LAN_IP}" dev "${LAN}"; ip link set "${LAN}" up; }
        else
            ip addr replace "${LAN_IP}" dev "${LAN}"; ip link set "${LAN}" up
        fi
    else
        warn "Dongle LAN (enx*) tidak terdeteksi — colok ulang USB lalu 'up' lagi."
    fi

    step "Sub-interface VLAN: ${VIF88}(id ${VLAN88_ID})=${ATK_GW} · ${VIF20}(id ${VLAN20_ID})=${VIC_GW}"
    if [[ -n "${LAN}" && -e "/sys/class/net/${LAN}" ]]; then
        setup_vlan() { # <vif> <id> <ip/cidr>
            local vif="$1" vid="$2" vip="$3"
            if command -v nmcli >/dev/null; then
                nmcli connection delete "sagedral-$vif" >/dev/null 2>&1 || true
                nmcli connection add type vlan con-name "sagedral-$vif" ifname "$vif" dev "${LAN}" id "$vid" \
                    ipv4.method manual ipv4.addresses "$vip" ipv6.method ignore \
                    connection.autoconnect yes connection.autoconnect-priority 90 >/dev/null 2>&1 \
                    && nmcli connection up "sagedral-$vif" >/dev/null 2>&1 && return 0
            fi
            # fallback iproute2
            ip link show "$vif" >/dev/null 2>&1 || ip link add link "${LAN}" name "$vif" type vlan id "$vid"
            ip addr replace "$vip" dev "$vif"; ip link set "$vif" up
        }
        setup_vlan "${VIF88}" "${VLAN88_ID}" "${ATK_GW}/24"
        setup_vlan "${VIF20}" "${VLAN20_ID}" "${VIC_GW}/24"
        # Dongle USB cdc_ether punya maxmtu=1500; tag 802.1Q (+4 byte) membuat paket
        # TCP MSS 1460 (IP 1500 -> frame 1504) ter-drop/Connection reset pada payload besar!
        ip link set dev "${VIF88}" mtu 1496 2>/dev/null || true
        ip link set dev "${VIF20}" mtu 1496 2>/dev/null || true
    fi

    step "DHCP dua VLAN + reservasi IP TETAP (attacker ${ATTACKER_IP}, victim ${VICTIM_IP})"
    install -d /etc/sagedral
    for f in /etc/dnsmasq.d/sagedral-lab.conf.disabled; do [[ -f "$f" ]] && rm -f "$f"; done
    LEASES=/var/lib/misc/dnsmasq.leases
    # Resolusi MAC per-peran: env -> file (bila MAC itu masih punya lease / tak ada
    # lease lain) -> lease TERBARU di subnet. Jadi ganti NIC/laptop (MAC baru dapat
    # IP pool, mis. .170) otomatis memindahkan reservasi ke MAC baru — file tak basi.
    resolve_mac() {   # <file> <env_val> <subnet_prefix>
        local file="$1" envval="$2" prefix="$3" mac="" fmac="" lmac=""
        [[ -s "$file" ]] && fmac="$(head -1 "$file")"; fmac="${fmac,,}"
        lmac="$(awk -v p="$prefix" '$3 ~ ("^" p) && $1+0 >= best {best=$1+0; m=$2} END{print m}' "$LEASES" 2>/dev/null)"
        lmac="${lmac,,}"
        if   [[ -n "$envval" ]]; then mac="${envval,,}"
        elif [[ -n "$fmac" ]] && { [[ -z "$lmac" ]] || grep -qi " ${fmac} " "$LEASES" 2>/dev/null; }; then mac="$fmac"
        else mac="$lmac"
             [[ -n "$fmac" && "$fmac" != "$lmac" ]] && warn "MAC ${prefix}x berubah: ${fmac} -> ${lmac} (dari lease aktif)" >&2
        fi
        echo "$mac"
    }
    ATK_MAC="$(resolve_mac "${ATTACKER_MAC_FILE}" "${ATTACKER_MAC:-}" "192.168.88.")"
    VIC_MAC="$(resolve_mac "${VICTIM_MAC_FILE}"   "${VICTIM_MAC:-}"   "192.168.20.")"
    RES=""
    if [[ -n "$ATK_MAC" ]]; then printf '%s\n' "$ATK_MAC" > "${ATTACKER_MAC_FILE}"
        RES+="dhcp-host=${ATK_MAC},${ATTACKER_IP},attacker,infinite"$'\n'; ok "reservasi attacker ${ATK_MAC} -> ${ATTACKER_IP}"
    else warn "MAC attacker belum diketahui -> set env ATTACKER_MAC=.. atau jalankan attacker_launch.ps1 (DHCP) lalu ulangi 'up'."; fi
    if [[ -n "$VIC_MAC" ]]; then printf '%s\n' "$VIC_MAC" > "${VICTIM_MAC_FILE}"
        RES+="dhcp-host=${VIC_MAC},${VICTIM_IP},victim,infinite"$'\n'; ok "reservasi victim ${VIC_MAC} -> ${VICTIM_IP}"
    else warn "MAC victim belum diketahui -> set env VICTIM_MAC=.. atau jalankan victim_launch.ps1 (DHCP) lalu ulangi 'up'."; fi
    # Buang lease lama MAC tsb agar langsung dapat IP reservasi saat renew.
    for m in "$ATK_MAC" "$VIC_MAC"; do [[ -n "$m" ]] && sed -i "/ ${m} /Id" "$LEASES" 2>/dev/null || true; done
    # dnsmasq menolak start bila ada bind-interfaces (mis. paket ubuntu-fan) bersama
    # bind-dynamic kita: "cannot set --bind-interfaces and --bind-dynamic".
    for f in /etc/dnsmasq.d/*; do
        [[ -f "$f" && "$f" != /etc/dnsmasq.d/sagedral-lab.conf ]] || continue
        grep -qE '^[[:space:]]*bind-interfaces' "$f" || continue
        sed -i -E 's/^([[:space:]]*bind-interfaces)/# \1  # dinonaktifkan lab_prepare.sh (bentrok bind-dynamic)/' "$f" \
            && ok "bind-interfaces di $(basename "$f") dinonaktifkan (bentrok bind-dynamic)"
    done
    cat > /etc/dnsmasq.d/sagedral-lab.conf <<EOF
# Dibuat oleh lab_prepare.sh — DHCP HANYA di VLAN attacker & victim (bukan WAN).
# IP tetap via reservasi; pool dinamis DIGESER agar tak menabrak IP reservasi.
port=0
# bind-dynamic (bukan bind-interfaces): ikat vlan88/vlan20 begitu interface muncul,
# walau dibuat async oleh nmcli -> attacker vlan88 pasti dapat DHCP (bukan hanya victim).
bind-dynamic
except-interface=lo
except-interface=${WAN}
interface=${VIF88}
interface=${VIF20}
dhcp-range=set:atk,192.168.88.100,192.168.88.254,255.255.255.0,12h
dhcp-option=tag:atk,3,${ATK_GW}
dhcp-option=tag:atk,6,8.8.8.8,1.1.1.1
dhcp-range=set:vic,192.168.20.100,192.168.20.200,255.255.255.0,12h
dhcp-option=tag:vic,3,${VIC_GW}
dhcp-option=tag:vic,6,8.8.8.8,1.1.1.1
${RES}
EOF
    systemctl restart dnsmasq || warn "dnsmasq gagal start (journalctl -u dnsmasq)."

    step "Firewall (NAT hanya -o ${WAN}; forward antar-VLAN + ke WAN)"
    # Hapus NAT ke interface internal (merusak: IP asli hilang) & duplikat.
    for i in "${LAN}" "${VIF88}" "${VIF20}"; do
        [[ -n "$i" ]] && while iptables -t nat -D POSTROUTING -o "$i" -j MASQUERADE 2>/dev/null; do :; done
    done
    while iptables -t nat -D POSTROUTING -o "${WAN}" -j MASQUERADE 2>/dev/null; do :; done
    iptables -t nat -A POSTROUTING -o "${WAN}" -j MASQUERADE
    # Chain lab (policy FORWARD=DROP akibat Docker).
    iptables -N "${CHAIN}" 2>/dev/null || iptables -F "${CHAIN}"
    iptables -A "${CHAIN}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    iptables -A "${CHAIN}" -i "${VIF88}" -o "${WAN}" -j ACCEPT
    iptables -A "${CHAIN}" -i "${VIF20}" -o "${WAN}" -j ACCEPT
    # Segmen manajemen (MikroTik 10.10.10.2 + Wi-Fi admin yang di-NAT ke situ) -> internet.
    # Tanpa ini DNS/NTP MikroTik di-DROP (policy FORWARD=DROP) -> MikroTik mengulang
    # query tanpa balasan -> BEH-002/BEH-004 membaca sebagai "DDoS" (2026-12-06).
    [[ -n "${LAN}" ]] && iptables -A "${CHAIN}" -i "${LAN}" -o "${WAN}" -j ACCEPT
    iptables -A "${CHAIN}" -i "${VIF88}" -o "${VIF20}" -j ACCEPT   # attacker -> victim (DIINSPEKSI)
    iptables -A "${CHAIN}" -i "${VIF20}" -o "${VIF88}" -j ACCEPT   # victim  -> attacker
    iptables -C FORWARD -j "${CHAIN}" 2>/dev/null || iptables -I FORWARD 1 -j "${CHAIN}"
    iptables -C INPUT -p tcp --dport 8000 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 8000 -j ACCEPT
    iptables -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 22 -j ACCEPT
    # Clamp TCP MSS <= 1452 di semua jalur VLAN agar frame ber-tag 802.1Q tak pernah > 1500 (maxmtu dongle USB)
    for ch in FORWARD INPUT OUTPUT; do
        iptables -t mangle -C "$ch" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1452 2>/dev/null \
            || iptables -t mangle -I "$ch" 1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1452 2>/dev/null || true
    done

    step "SSH server + kunci laptop Attacker (siap remote debug/konfirmasi)"
    if ! command -v sshd >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
            || warn "Install openssh-server gagal (cek internet ${WAN})."
    fi
    systemctl enable --now ssh >/dev/null 2>&1 || systemctl enable --now sshd >/dev/null 2>&1 || warn "sshd gagal diaktifkan."
    PUBKEY_LINE="${ATTACKER_SSH_PUBKEY:-}"
    if [[ -z "${PUBKEY_LINE}" && -f "${ATTACKER_SSH_PUBKEY_FILE:-${PUBKEY_DEFAULT_FILE}}" ]]; then
        PUBKEY_LINE="$(tr -d '\r' < "${ATTACKER_SSH_PUBKEY_FILE:-${PUBKEY_DEFAULT_FILE}}" | grep -m1 '^ssh-' || true)"
    fi
    if [[ -n "${LAB_USER}" ]] && id "${LAB_USER}" >/dev/null 2>&1; then
        LAB_HOME="$(getent passwd "${LAB_USER}" | cut -d: -f6)"
        LAB_GROUP="$(id -gn "${LAB_USER}")"
        if [[ -n "${LAB_HOME}" && -d "${LAB_HOME}" && -n "${PUBKEY_LINE}" ]]; then
            install -d -m 0700 -o "${LAB_USER}" -g "${LAB_GROUP}" "${LAB_HOME}/.ssh"
            touch "${LAB_HOME}/.ssh/authorized_keys"
            KEY_BLOB="$(awk '{print $2}' <<<"${PUBKEY_LINE}")"
            if [[ -n "${KEY_BLOB}" ]] && ! grep -qF "${KEY_BLOB}" "${LAB_HOME}/.ssh/authorized_keys" 2>/dev/null; then
                printf '%s\n' "${PUBKEY_LINE}" >> "${LAB_HOME}/.ssh/authorized_keys"
            fi
            chown "${LAB_USER}:${LAB_GROUP}" "${LAB_HOME}/.ssh/authorized_keys"
            chmod 0600 "${LAB_HOME}/.ssh/authorized_keys"
            ok "SSH key attacker dipasang ke ${LAB_USER}@${ATK_GW} (${LAB_HOME}/.ssh/authorized_keys)"
        fi
        if [[ "${LAB_NOPASSWD_SUDO}" == "1" ]] && command -v visudo >/dev/null 2>&1; then
            SUDO_TMP="$(mktemp)"
            printf '%s ALL=(ALL) NOPASSWD: ALL\n' "${LAB_USER}" > "${SUDO_TMP}"
            chmod 0440 "${SUDO_TMP}"
            if visudo -cf "${SUDO_TMP}" >/dev/null 2>&1; then
                mv -f "${SUDO_TMP}" /etc/sudoers.d/sagedral-lab
                chown root:root /etc/sudoers.d/sagedral-lab
                chmod 0440 /etc/sudoers.d/sagedral-lab
                ok "sudo tanpa-password aktif untuk ${LAB_USER} (remote diagnostik/update non-interaktif)"
            else
                rm -f "${SUDO_TMP}"
            fi
        fi
    else
        warn "User Linux non-root tidak ditemukan (set SSH_LAB_USER=<nama>)."
    fi

    step "Konfigurasi MikroTik (VLAN) dari Linux"
    # Pakai '+x' agar password KOSONG (umum di MikroTik) tetap memicu langkah ini.
    if [[ -n "${MIKROTIK_PASSWORD+x}" ]]; then
        if MIKROTIK_PASSWORD="${MIKROTIK_PASSWORD}" python3 "${PROJECT_DIR}/scripts/testing/mikrotik_setup.py" \
             --host "${MIKROTIK_IP}" --user "${MIKROTIK_USER:-admin}" \
             --admin-pass "${MIKROTIK_WIFI_PSK:-GANTI_PASSWORD_ADMIN}"; then
            ok "MikroTik dikonfigurasi VLAN via API (${MIKROTIK_IP})"
        else
            warn "mikrotik_setup gagal (cek API ${MIKROTIK_IP}:8728 & password). Bisa juga sudah ter-set."
        fi
    else
        warn "MIKROTIK_PASSWORD tak diset -> lewati config MikroTik (anggap sudah dikonfigurasi)."
        warn "  Untuk ikutkan (password kosong): sudo MIKROTIK_PASSWORD= MIKROTIK_WIFI_PSK='<psk>' bash $0 up"
    fi

    step "Sinkronisasi kode, config lab (whitelist + exclude SSH), service SAGEDRAL-ML + observer"
    if [[ -d /opt/sagedral-ml/src && -f "${PROJECT_DIR}/scripts/sync_source.sh" ]]; then
        if bash "${PROJECT_DIR}/scripts/sync_source.sh" "${PROJECT_DIR}" /opt/sagedral-ml/src >/dev/null; then
            ok "Kode terbaru tersinkron ke /opt/sagedral-ml/src"
        else
            warn "sync_source.sh gagal."
        fi
    fi
    PY_BIN="/opt/sagedral-ml/venv/bin/python"
    [[ -x "${PY_BIN}" ]] || PY_BIN="$(command -v python3 || true)"
    if [[ -n "${PY_BIN}" && -f /etc/sagedral/config.toml ]]; then
        LAN_ENV="${LAN}" ATK_IP_ENV="${ATTACKER_IP}" "${PY_BIN}" - <<'PYEOF' && ok "config.toml diselaraskan (whitelist attacker ${ATTACKER_IP}, exclude_ssh_traffic=true, interface=${LAN:-tetap})" || warn "Gagal memperbarui /etc/sagedral/config.toml"
import os, sys
try:
    import tomli, tomli_w
except Exception:
    sys.exit(0)
cfg_path = "/etc/sagedral/config.toml"
with open(cfg_path, "rb") as f:
    data = tomli.load(f)
cap = data.setdefault("capture", {})
lan = os.environ.get("LAN_ENV", "").strip()
if lan:
    cap["interface"] = lan
cap["exclude_api_traffic"] = True
cap["exclude_ssh_traffic"] = True
ips = data.setdefault("ips", {})
wl = list(ips.get("whitelist") or [])
atk_ip = os.environ.get("ATK_IP_ENV", "192.168.88.10").strip()
for must in (atk_ip, "192.168.88.1", "192.168.20.1", "10.10.10.1", "10.10.10.2"):
    if must and must not in wl:
        wl.append(must)
ips["whitelist"] = wl
with open(cfg_path, "wb") as f:
    tomli_w.dump(data, f)
PYEOF
    fi
    if [[ -x /usr/local/bin/sagedral-ml ]]; then
        SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml /usr/local/bin/sagedral-ml unblock "${ATTACKER_IP}" >/dev/null 2>&1 || true
    fi
    nft delete element inet sagedral blocklist "{ ${ATTACKER_IP} }" >/dev/null 2>&1 || true
    if systemctl is-enabled --quiet sagedral-ml 2>/dev/null; then
        systemctl restart sagedral-ml || warn "sagedral-ml gagal restart (journalctl -u sagedral-ml)."
    else
        warn "service sagedral-ml belum terpasang — jalankan scripts/install.sh dulu."
    fi
    if [[ -f "${PROJECT_DIR}/scripts/install_observer.sh" ]]; then
        LAN="${LAN}" VIF88="${VIF88}" VIF20="${VIF20}" bash "${PROJECT_DIR}/scripts/install_observer.sh" "${PROJECT_DIR}" >/dev/null 2>&1 \
            && ok "observer aktif (snapshot: testing-reports/observer/latest.md)" \
            || warn "observer belum aktif (cek scripts/install_observer.sh)."
    fi
fi

# ============================================================= CHECK
step "Cek kesiapan lab (VLAN trunk)"
[[ "$(sysctl -n net.ipv4.ip_forward)" == "1" ]] && ok "ip_forward=1" || bad "ip_forward=0"
ip -4 addr show dev "${WAN}" 2>/dev/null | grep -q inet && ok "WAN ${WAN} punya IP" || bad "WAN ${WAN} tanpa IP"
if [[ -n "${LAN}" && -e "/sys/class/net/${LAN}" ]]; then
    ip -4 addr show dev "${LAN}" | grep -q "${LAN_IP%/*}" && ok "mgmt ${LAN}=${LAN_IP}" || bad "mgmt ${LAN} belum ${LAN_IP}"
    ping -c2 -W1 "${MIKROTIK_IP}" >/dev/null 2>&1 && ok "ping MikroTik ${MIKROTIK_IP}" || bad "MikroTik ${MIKROTIK_IP} tidak reply (trunk/kabel ether1?)"
else
    bad "Dongle LAN (enx*) tidak terdeteksi — colok ulang USB"
fi
ip -4 addr show dev "${VIF88}" 2>/dev/null | grep -q "${ATK_GW}" && ok "${VIF88}=${ATK_GW}/24 (GW attacker)" || bad "${VIF88} belum ${ATK_GW}/24"
ip -4 addr show dev "${VIF20}" 2>/dev/null | grep -q "${VIC_GW}" && ok "${VIF20}=${VIC_GW}/24 (GW victim)" || bad "${VIF20} belum ${VIC_GW}/24"
systemctl is-active --quiet dnsmasq && ok "dnsmasq aktif" || bad "dnsmasq tidak aktif"
BIND_CONFLICT="$(grep -lE '^[[:space:]]*bind-interfaces' /etc/dnsmasq.d/* 2>/dev/null | tr '\n' ' ')"
[[ -n "${BIND_CONFLICT}" ]] && grep -qE '^[[:space:]]*bind-dynamic' /etc/dnsmasq.d/sagedral-lab.conf 2>/dev/null \
    && bad "bind-interfaces di ${BIND_CONFLICT}bentrok dengan bind-dynamic (dnsmasq gagal start) -> jalankan 'up'"
# DHCP tidak boleh listen di WAN (rogue DHCP ke jaringan rumah!)
ss -lunp 2>/dev/null | awk '/dnsmasq/ && /:67 /{print $5}' | grep -qE "%(${WAN})" \
    && bad "dnsmasq listen di WAN ${WAN} (ROGUE DHCP!)" || ok "DHCP tidak di WAN"
for i in "${LAN}" "${VIF88}" "${VIF20}"; do
    [[ -n "$i" ]] && iptables -t nat -C POSTROUTING -o "$i" -j MASQUERADE 2>/dev/null \
        && bad "Ada MASQUERADE -o $i (IP asli attacker/victim hilang!)"
done
iptables -t nat -C POSTROUTING -o "${WAN}" -j MASQUERADE 2>/dev/null && ok "MASQUERADE -o ${WAN}" || bad "MASQUERADE -o ${WAN} tidak ada (internet mati)"
iptables -C FORWARD -j "${CHAIN}" 2>/dev/null && ok "chain ${CHAIN} di FORWARD" || bad "chain ${CHAIN} belum terpasang"
iptables -S "${CHAIN}" 2>/dev/null | grep -q -- "-i ${VIF88} -o ${VIF20}" && ok "forward ${VIF88}->${VIF20} (inspeksi)" || bad "forward antar-VLAN belum ada"
[[ -n "${LAN}" ]] && { iptables -S "${CHAIN}" 2>/dev/null | grep -q -- "-i ${LAN} -o ${WAN}" \
    && ok "forward mgmt ${LAN}->${WAN} (DNS/NTP MikroTik + Wi-Fi admin)" \
    || bad "forward mgmt ${LAN}->${WAN} belum ada: DNS MikroTik di-drop -> retry -> alert DDoS palsu"; }
iptables -S FORWARD 2>/dev/null | grep -q NFQUEUE && bad "Ada rule NFQUEUE di FORWARD — semua traffic ter-drop (SAGEDRAL tak pakai NFQUEUE)"
systemctl is-active --quiet sagedral-ml && ok "service sagedral-ml aktif" || bad "service sagedral-ml tidak aktif"
if systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null || ss -ltn 2>/dev/null | grep -q ':22 '; then
    ok "SSH server aktif (:22)"
else
    bad "SSH server belum aktif (jalankan 'up')"
fi
iptables -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null && ok "firewall INPUT tcp/22 terbuka" || warn "aturan eksplisit INPUT tcp/22 belum ada (jalankan 'up')"
if [[ -n "${LAB_USER}" ]] && id "${LAB_USER}" >/dev/null 2>&1; then
    LH="$(getent passwd "${LAB_USER}" | cut -d: -f6)"
    KB="$(tr -d '\r' < "${PUBKEY_DEFAULT_FILE}" 2>/dev/null | awk '/^ssh-/{print $2; exit}')"
    if [[ -n "${KB}" ]] && grep -qF "${KB}" "${LH}/.ssh/authorized_keys" 2>/dev/null; then
        ok "SSH key attacker siap -> ssh ${LAB_USER}@${ATK_GW} (atau @10.10.10.1)"
    else
        bad "SSH key attacker belum terpasang di ${LH}/.ssh/authorized_keys (jalankan 'up')"
    fi
fi
grep -q "${ATTACKER_IP}" /etc/sagedral/config.toml 2>/dev/null && ok "Attacker ${ATTACKER_IP} di whitelist IPS" || warn "Attacker ${ATTACKER_IP} belum di whitelist IPS (jalankan 'up')"
CAP_IF="$(sed -n 's/^[[:space:]]*interface *= *"\(.*\)".*/\1/p' /etc/sagedral/config.toml 2>/dev/null | head -1)"
[[ -n "${LAN}" && "${CAP_IF}" == "${LAN}" ]] && ok "capture.interface=${CAP_IF} (trunk parent)" || warn "capture.interface='${CAP_IF}' (LAN='${LAN}' — set ke trunk parent agar lihat semua VLAN)"
BL="$(nft list set inet sagedral blocklist 2>/dev/null | grep -oE '(10\.10\.10\.[12]|192\.168\.(88|20)\.1)\b' | sort -u | tr '\n' ' ')"
[[ -n "${BL}" ]] && bad "IP infrastruktur di blocklist: ${BL}(unblock via dashboard / 'sagedral-ml unblock')"
# lease victim (informatif)
LEASE="$(awk -v ip="${VICTIM_IP}" '$3==ip {print $4}' /var/lib/misc/dnsmasq.leases 2>/dev/null)"
if [[ -n "${LEASE}" ]]; then ok "victim ${VICTIM_IP} = ${LEASE}"
else
    OTHER="$(awk -v ip="${VICTIM_IP}" '$3 ~ /^192\.168\.20\./ && $3!=ip {print $3" ("$2" "$4")"}' /var/lib/misc/dnsmasq.leases 2>/dev/null | tail -1)"
    if [[ -n "${OTHER}" ]]; then
        warn "victim dapat IP pool ${OTHER}, bukan ${VICTIM_IP} — MAC reservasi basi ($(head -1 "${VICTIM_MAC_FILE}" 2>/dev/null)); jalankan 'up' lalu renew DHCP di victim"
    else
        warn "belum ada lease untuk ${VICTIM_IP} (victim belum colok ether3?)"
    fi
fi

echo ""
if [[ -x /usr/local/bin/sagedral-ml && -f /etc/sagedral/config.toml ]]; then
    CTOK="$(SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml /usr/local/bin/sagedral-ml campaign token 2>/dev/null | tail -n1 || true)"
    [[ -n "${CTOK}" ]] && echo -e "  ${G}[INFO]${N} Campaign Token aktif : ${CTOK}"
fi
[[ -n "${LAB_USER}" ]] && echo -e "  ${G}[INFO]${N} Koneksi SSH Attacker : ssh ${LAB_USER}@${ATK_GW}"
if [[ ${FAILS} -eq 0 ]]; then echo -e "${G}Lab SIAP untuk testing & remote SSH debug (desain VLAN).${N}"
else echo -e "${R}${FAILS} cek gagal.${N} Perbaiki lalu ulangi: sudo bash scripts/testing/lab_prepare.sh up"; fi
exit $(( FAILS > 0 ))

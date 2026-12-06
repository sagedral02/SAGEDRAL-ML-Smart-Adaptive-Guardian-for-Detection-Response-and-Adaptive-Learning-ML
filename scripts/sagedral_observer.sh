#!/usr/bin/env bash
# ==============================================================================
# SAGEDRAL-ML OBSERVER — full-stack health & fault-localisation logger
# ------------------------------------------------------------------------------
# Berjalan sebagai systemd service (sagedral-observer.service) di laptop LINUX.
# Setiap interval, memeriksa SELURUH jalur sistem dan MELABELI setiap kegagalan
# dengan LAPISAN yang menjadi tersangka, sehingga saat terjadi masalah kita tahu
# PASTI letaknya: konfigurasi LINUX, sistem SAGEDRAL, ROUTER MikroTik, VICTIM,
# atau ATTACKER.
#
# Topologi (peskiza.md §2, desain VLAN trunk):
#   enp1s0  -> WAN ke modem (DHCP)
#   enxc8   -> trunk ke MikroTik ether1 ; untagged = 10.10.10.1/24 (mgmt)
#     vlan88 (id 88) = 192.168.88.1/24  -> gateway ATTACKER (ether2)
#     vlan20 (id 20) = 192.168.20.1/24  -> gateway VICTIM   (ether3)
#   MikroTik ether1=10.10.10.2 (trunk) ; wlan1 = admin dashboard
#   VICTIM 192.168.20.50:80 ; ATTACKER 192.168.88.x
#
# Output:
#   /var/log/sagedral-observer.log   (manusia; dirotasi saat > MAXBYTES)
#   /var/log/sagedral-observer.jsonl (satu objek JSON per-cycle; untuk mesin)
#   stdout -> journal (journalctl -u sagedral-observer -f)
#
# Override via environment (atau /etc/sagedral/observer.env):
#   INTERVAL=15 LAN=enxc8 VIF88=vlan88 VIF20=vlan20 WAN=enp1s0
#   VICTIM_IP=192.168.20.50 VICTIM_PORT=80 ROUTER_IP=10.10.10.2
#   API_URL=http://127.0.0.1:8000 DB=/var/lib/sagedral-ml/sagedral.db
#   MAXBYTES=20000000  ONESHOT=0
# ==============================================================================
set -u

# ---- load optional env file ----
[[ -f /etc/sagedral/observer.env ]] && set -a && . /etc/sagedral/observer.env && set +a

INTERVAL="${INTERVAL:-15}"
detect_wan() {  # interface rute default aktif (metric terkecil), bukan interface lab/docker
    ip -4 route show default 2>/dev/null | awk '{d="";m=0;for(i=1;i<=NF;i++){if($i=="dev")d=$(i+1);if($i=="metric")m=$(i+1)}; if(d!="")print m, d}' \
        | grep -Ev ' (vlan[0-9]+|enx[0-9a-f]+|br-[0-9a-f]+|docker[0-9]*|veth.*)$' | sort -n | awk 'NR==1{print $2}'
}
WAN="${WAN:-auto}"
WAN_SETTING="${WAN}"
if [[ "${WAN_SETTING}" == "auto" ]]; then WAN="$(detect_wan)"; WAN="${WAN:-enp1s0}"; fi
VICTIM_IP="${VICTIM_IP:-192.168.20.50}"
VICTIM_PORT="${VICTIM_PORT:-80}"
ROUTER_IP="${ROUTER_IP:-10.10.10.2}"
MGMT_IP="${MGMT_IP:-10.10.10.1}"
GW88="${GW88:-192.168.88.1}"
GW20="${GW20:-192.168.20.1}"
API_URL="${API_URL:-http://127.0.0.1:8000}"
DB="${DB:-/var/lib/sagedral-ml/sagedral.db}"
ONESHOT="${ONESHOT:-0}"
VIF88="${VIF88:-vlan88}"
VIF20="${VIF20:-vlan20}"

# ---- tentukan folder output ----------------------------------------------
# Jika REPO_DIR diset (oleh install.sh/update.sh), tulis snapshot ke dalam
# repo (testing-reports/observer/) supaya tinggal commit & push. Bila tidak,
# coba deteksi git root dari lokasi skrip; fallback ke /var/log.
if [[ -z "${REPO_DIR:-}" ]]; then
    _sd="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
    if git -C "${_sd:-/nonexistent}" rev-parse --show-toplevel >/dev/null 2>&1; then
        REPO_DIR="$(git -C "$_sd" rev-parse --show-toplevel)"
    fi
fi
if [[ -n "${REPO_DIR:-}" && -d "$REPO_DIR" ]]; then
    OUTDIR="${OUTDIR:-${REPO_DIR}/testing-reports/observer}"
else
    OUTDIR="${OUTDIR:-/var/log}"
fi
mkdir -p "$OUTDIR" 2>/dev/null || true
LOG="${LOG:-${OUTDIR}/observer.log}"
JSONL="${JSONL:-${OUTDIR}/observer.jsonl}"
LATEST_MD="${LATEST_MD:-${OUTDIR}/latest.md}"
LATEST_JSON="${LATEST_JSON:-${OUTDIR}/latest.json}"
MAXBYTES="${MAXBYTES:-4000000}"
# Pemilik file output (agar `git add/commit` oleh user non-root lancar).
REPO_OWNER="${REPO_OWNER:-${SUDO_USER:-}}"
declare -a RESULTS=()

# ---- auto-detect dongle (LAN trunk) if not given ----
if [[ -z "${LAN:-}" ]]; then
    LAN="$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^enx' | head -n1)"
    LAN="${LAN:-enxc8}"
fi

CYCLE=0
OK=0; FAIL=0; SKIP=0
declare -a FAULTS=()

ts() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }

rotate_if_big() {
    local f="$1"
    [[ -f "$f" ]] || return 0
    local sz
    sz=$(stat -c%s "$f" 2>/dev/null || echo 0)
    if (( sz > MAXBYTES )); then
        mv -f "$f" "${f}.1" 2>/dev/null || true
    fi
}

emit() { # emit <LINE>  -> log file + stdout(journal)
    printf '%s\n' "$1" | tee -a "$LOG" >/dev/null
    printf '%s\n' "$1"
}

check() { # check <LAYER> <name> <status OK|FAIL|SKIP> <detail> [hint]
    local layer="$1" name="$2" status="$3" detail="$4" hint="${5:-}"
    case "$status" in
        OK)   OK=$((OK+1));   emit "[OK]   ${layer}  ${name} :: ${detail}"
              RESULTS+=("| ✅ OK | ${layer} | ${name} | ${detail} |");;
        SKIP) SKIP=$((SKIP+1)); emit "[SKIP] ${layer}  ${name} :: ${detail}"
              RESULTS+=("| ⏭️ SKIP | ${layer} | ${name} | ${detail} |");;
        FAIL) FAIL=$((FAIL+1)); FAULTS+=("${layer}:${name}")
              emit "[FAIL] ${layer}  ${name} :: ${detail}"
              [[ -n "$hint" ]] && emit "        └─ FAULT[${layer}] ${hint}"
              RESULTS+=("| ❌ **FAIL** | ${layer} | ${name} | ${detail}${hint:+ — _${hint}_} |");;
    esac
}

have() { command -v "$1" >/dev/null 2>&1; }
is_root() { [[ $EUID -eq 0 ]]; }

# ----------------------------------------------------------------------------
# One full probe cycle
# ----------------------------------------------------------------------------
run_cycle() {
    # WAN=auto: re-detect each cycle (modem down -> phone hotspot, and back).
    if [[ "${WAN_SETTING}" == "auto" ]]; then WAN="$(detect_wan)"; WAN="${WAN:-enp1s0}"; fi
    CYCLE=$((CYCLE+1))
    OK=0; FAIL=0; SKIP=0; FAULTS=(); RESULTS=()
    rotate_if_big "$LOG"
    emit ""
    emit "================================================================"
    emit "  SAGEDRAL OBSERVER · cycle ${CYCLE} · $(ts) · host $(hostname)"
    emit "  LAN=${LAN} WAN=${WAN} VIF88=${VIF88} VIF20=${VIF20}"
    emit "================================================================"

    # ---------- LAYER: LINUX (host networking) ----------
    # WAN uplink + internet
    local wan_ip
    wan_ip="$(ip -o -4 addr show dev "$WAN" 2>/dev/null | awk '{print $4}' | head -n1)"
    if [[ -n "$wan_ip" ]]; then
        if ping -c1 -W2 1.1.1.1 >/dev/null 2>&1; then
            check LINUX "wan-internet" OK "${WAN}=${wan_ip} internet=reachable"
        else
            check LINUX "wan-internet" FAIL "${WAN}=${wan_ip} internet=UNREACHABLE" \
                  "cek modem/ISP & NAT MASQUERADE -o ${WAN}; ini bisa juga sisi ISP"
        fi
    else
        check LINUX "wan-ip" FAIL "${WAN} tidak punya IPv4" \
              "jalankan dhclient ${WAN} / cek kabel ke modem"
    fi

    # dongle mgmt IP
    local lan_ip
    lan_ip="$(ip -o -4 addr show dev "$LAN" 2>/dev/null | awk '{print $4}' | head -n1)"
    if [[ "$lan_ip" == "${MGMT_IP}/"* ]]; then
        check LINUX "dongle-mgmt-ip" OK "${LAN}=${lan_ip}"
    else
        check LINUX "dongle-mgmt-ip" FAIL "${LAN} IP='${lan_ip:-none}' (harap ${MGMT_IP}/24)" \
              "dongle re-enumerate? (F-007) pasang profil NM statis sagedral-lan / ip addr add ${MGMT_IP}/24 dev ${LAN}"
    fi

    # VLAN subinterfaces (attacker & victim gateways)
    local v88 v20
    v88="$(ip -o -4 addr show dev "$VIF88" 2>/dev/null | awk '{print $4}' | head -n1)"
    v20="$(ip -o -4 addr show dev "$VIF20" 2>/dev/null | awk '{print $4}' | head -n1)"
    if [[ "$v88" == "${GW88}/"* ]]; then
        check LINUX "vlan88-attacker-gw" OK "${VIF88}=${v88}"
    else
        check LINUX "vlan88-attacker-gw" FAIL "${VIF88} IP='${v88:-none}' (harap ${GW88}/24)" \
              "ip link add link ${LAN} name ${VIF88} type vlan id 88 ; ip addr add ${GW88}/24 dev ${VIF88} ; ip link set ${VIF88} up"
    fi
    if [[ "$v20" == "${GW20}/"* ]]; then
        check LINUX "vlan20-victim-gw" OK "${VIF20}=${v20}"
    else
        check LINUX "vlan20-victim-gw" FAIL "${VIF20} IP='${v20:-none}' (harap ${GW20}/24)" \
              "ip link add link ${LAN} name ${VIF20} type vlan id 20 ; ip addr add ${GW20}/24 dev ${VIF20} ; ip link set ${VIF20} up"
    fi

    # ip_forward
    local fwd
    fwd="$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)"
    if [[ "$fwd" == "1" ]]; then
        check LINUX "ip-forward" OK "net.ipv4.ip_forward=1"
    else
        check LINUX "ip-forward" FAIL "net.ipv4.ip_forward=${fwd}" \
              "sysctl -w net.ipv4.ip_forward=1 (antar-VLAN tak akan dirouting tanpa ini)"
    fi

    # NAT: masquerade HANYA -o WAN, dan TIDAK ada NAT antar-VLAN
    if is_root && have iptables; then
        if iptables -t nat -S POSTROUTING 2>/dev/null | grep -q -- "-o ${WAN}.*MASQUERADE"; then
            check LINUX "nat-wan-masq" OK "MASQUERADE -o ${WAN} ada"
        else
            check LINUX "nat-wan-masq" FAIL "MASQUERADE -o ${WAN} tidak ditemukan" \
                  "iptables -t nat -A POSTROUTING -o ${WAN} -j MASQUERADE (internet attacker/victim mati tanpa ini)"
        fi
        if iptables -S FORWARD 2>/dev/null | grep -q -- "-P FORWARD ACCEPT" \
           || iptables -S 2>/dev/null | grep -q -- "-i ${LAN} -o ${WAN} .*ACCEPT"; then
            check LINUX "mgmt-forward" OK "forward ${LAN}->${WAN} diizinkan (DNS/NTP MikroTik)"
        else
            check LINUX "mgmt-forward" FAIL "forward ${LAN}->${WAN} di-DROP" \
                  "sudo bash scripts/testing/lab_prepare.sh up (DNS MikroTik tanpa balasan -> retry -> alert DDoS palsu)"
        fi
        if iptables -t nat -S POSTROUTING 2>/dev/null | grep -Eq -- "-o (${VIF88}|${VIF20}).*MASQUERADE"; then
            check LINUX "no-intervlan-nat" FAIL "ADA MASQUERADE ke VLAN internal" \
                  "HAPUS NAT antar-VLAN: sensor akan melihat IP ter-NAT, bukan IP asli attacker (F-003)"
        else
            check LINUX "no-intervlan-nat" OK "tidak ada NAT antar-VLAN (IP asli terjaga)"
        fi
    else
        check LINUX "nat-rules" SKIP "butuh root+iptables untuk inspeksi NAT"
    fi

    # ---------- LAYER: ROUTER (MikroTik link via trunk) ----------
    if ping -c1 -W2 "$ROUTER_IP" >/dev/null 2>&1; then
        check ROUTER "mikrotik-link" OK "ping ${ROUTER_IP} reply (trunk ${LAN}<->ether1 hidup)"
    else
        check ROUTER "mikrotik-link" FAIL "ping ${ROUTER_IP} tak membalas" \
              "cek kabel dongle<->ether1, IP ether1=${ROUTER_IP}/24, dan untagged/native VLAN mgmt di trunk"
    fi

    # ---------- LAYER: VICTIM (reachability + service) ----------
    if ping -c1 -W2 "$VICTIM_IP" >/dev/null 2>&1; then
        check VICTIM "victim-ping" OK "ping ${VICTIM_IP} reply"
    else
        check VICTIM "victim-ping" FAIL "ping ${VICTIM_IP} tak membalas" \
              "victim nyala & colok ether3? firewall ICMP victim? route vlan20 OK? (bisa VICTIM atau ROUTER ether3)"
    fi
    if have curl; then
        local code
        code="$(curl -s -o /dev/null -w '%{http_code}' -m 4 "http://${VICTIM_IP}:${VICTIM_PORT}/" 2>/dev/null)"
        code="${code:-000}"
        if [[ "$code" =~ ^(200|301|302|400|404)$ ]]; then
            check VICTIM "victim-http" OK "http ${VICTIM_IP}:${VICTIM_PORT} -> ${code}"
        else
            check VICTIM "victim-http" FAIL "http ${VICTIM_IP}:${VICTIM_PORT} -> ${code}" \
                  "jalankan victim_gui.py / victim_server.py, buka firewall TCP ${VICTIM_PORT} di victim"
        fi
    else
        check VICTIM "victim-http" SKIP "curl tidak terpasang"
    fi

    # ---------- LAYER: SAGEDRAL (the IPS itself) ----------
    if have systemctl; then
        if systemctl is-active --quiet sagedral-ml; then
            check SAGEDRAL "service" OK "sagedral-ml active"
        else
            check SAGEDRAL "service" FAIL "sagedral-ml TIDAK active ($(systemctl is-active sagedral-ml 2>/dev/null))" \
                  "systemctl status sagedral-ml -l ; journalctl -u sagedral-ml -n50"
        fi
    else
        check SAGEDRAL "service" SKIP "systemctl tak tersedia"
    fi

    if have curl; then
        local sc
        sc="$(curl -s -o /dev/null -w '%{http_code}' -m 4 "${API_URL}/api/v1/status" 2>/dev/null)"
        sc="${sc:-000}"
        if [[ "$sc" == "200" ]]; then
            check SAGEDRAL "api-status" OK "${API_URL}/api/v1/status -> 200"
        else
            local hz
            hz="$(curl -s -o /dev/null -w '%{http_code}' -m 4 "${API_URL}/healthz" 2>/dev/null)"
            hz="${hz:-000}"
            if [[ "$hz" == "200" ]]; then
                check SAGEDRAL "api-status" OK "${API_URL}/healthz -> 200 (status endpoint butuh auth?)"
            else
                check SAGEDRAL "api-status" FAIL "API tak merespons (status=${sc} healthz=${hz})" \
                      "service mati / port 8000 / config [api].host=0.0.0.0 ; cek journalctl"
            fi
        fi
    else
        check SAGEDRAL "api-status" SKIP "curl tidak terpasang"
    fi

    # capture interface sesuai config
    local cfg=/etc/sagedral/config.toml
    if [[ -f "$cfg" ]]; then
        local cap_if
        cap_if="$(grep -E '^\s*interface\s*=' "$cfg" | head -n1 | sed -E 's/.*=\s*"?([^"#]+)"?.*/\1/' | tr -d ' ')"
        if [[ -n "$cap_if" ]]; then
            if ip link show "$cap_if" >/dev/null 2>&1; then
                check SAGEDRAL "capture-iface" OK "config capture='${cap_if}' (ada di host)"
            else
                check SAGEDRAL "capture-iface" FAIL "capture='${cap_if}' TIDAK ada di host" \
                      "set [capture].interface ke trunk parent (${LAN}) agar sensor lihat semua VLAN"
            fi
        fi
    else
        check SAGEDRAL "config" FAIL "$cfg tidak ada" "pasang /etc/sagedral/config.toml (peskiza.md §6.1)"
    fi

    # nftables table + blocklist, dan infra TIDAK ikut terblok
    if is_root && have nft; then
        if nft list table inet sagedral >/dev/null 2>&1; then
            local nblock
            nblock="$(nft list set inet sagedral blocklist 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sort -u | wc -l)"
            check SAGEDRAL "nft-blocklist" OK "tabel inet sagedral ada; blocklist=${nblock} IP"
            # Cocokkan IP PERSIS (dulu regex prefiks: 192.168.20.1 ikut cocok 192.168.20.170 -> false FAIL).
            local infra_hit
            infra_hit="$(nft list set inet sagedral blocklist 2>/dev/null \
                | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' \
                | grep -xF -e "${ROUTER_IP}" -e "${GW88}" -e "${GW20}" -e "${MGMT_IP}" | sort -u | tr '\n' ' ')"
            if [[ -n "${infra_hit}" ]]; then
                check SAGEDRAL "infra-not-blocked" FAIL "IP infrastruktur ADA di blocklist: ${infra_hit}" \
                      "whitelist ${ROUTER_IP}/${GW88}/${GW20}/${MGMT_IP} di [ips].whitelist (F-003/F-008), lalu restart"
            else
                check SAGEDRAL "infra-not-blocked" OK "IP infrastruktur aman (tak terblok)"
            fi
        else
            check SAGEDRAL "nft-blocklist" FAIL "tabel inet sagedral tidak ada" \
                  "IPS belum pasang nftables; cek [ips].enabled=true & log service"
        fi
    else
        check SAGEDRAL "nft-blocklist" SKIP "butuh root+nft untuk baca blocklist"
    fi

    # database + model
    if have sqlite3 && [[ -f "$DB" ]]; then
        local na nb
        na="$(sqlite3 "$DB" 'select count(*) from alerts;' 2>/dev/null || echo '?')"
        nb="$(sqlite3 "$DB" 'select count(*) from blocked_ips where is_active=1;' 2>/dev/null || echo '?')"
        check SAGEDRAL "database" OK "db ok; alerts=${na} active_blocked=${nb}"
    elif [[ ! -f "$DB" ]]; then
        check SAGEDRAL "database" FAIL "DB ${DB} tidak ada" "service belum inisialisasi DB / path salah"
    else
        check SAGEDRAL "database" SKIP "sqlite3 tak terpasang"
    fi
    local mdl=/var/lib/sagedral-ml/models/active_model.json
    [[ -f /var/lib/sagedral-ml/models/metadata.json ]] && mdl=/var/lib/sagedral-ml/models/metadata.json
    if ls /var/lib/sagedral-ml/models/*.json >/dev/null 2>&1 || [[ -d /var/lib/sagedral-ml/models ]]; then
        check SAGEDRAL "model" OK "direktori model ada ($(ls /var/lib/sagedral-ml/models 2>/dev/null | wc -l) berkas)"
    else
        check SAGEDRAL "model" FAIL "direktori model kosong/absent" "latih/deploy model (sagedral-ml train) atau cek model_dir"
    fi

    # ---------- LAYER: ATTACKER (optional presence) ----------
    # Non-fatal: attacker mungkin belum dicolok. Hanya informatif.
    if ping -c1 -W1 "$GW88" >/dev/null 2>&1; then
        check ATTACKER "attacker-gw" OK "${GW88} (gateway attacker) hidup di Linux"
    else
        check ATTACKER "attacker-gw" SKIP "${GW88} tak merespons (VLAN88 belum siap / non-fatal)"
    fi

    # ---------- SUMMARY ----------
    local verdict faultstr
    if (( FAIL == 0 )); then
        verdict="HEALTHY"
        faultstr="-"
    else
        verdict="DEGRADED"
        faultstr="$(printf '%s ' "${FAULTS[@]}")"
    fi
    emit "----------------------------------------------------------------"
    emit "SUMMARY cycle ${CYCLE}: verdict=${verdict} ok=${OK} fail=${FAIL} skip=${SKIP}"
    emit "   layer-fault: ${faultstr}"
    emit "----------------------------------------------------------------"

    # JSONL (machine readable)
    rotate_if_big "$JSONL"
    local faults_json=""
    if (( FAIL > 0 )); then
        for f in "${FAULTS[@]}"; do faults_json+="\"${f}\","; done
        faults_json="${faults_json%,}"
    fi
    printf '{"ts":"%s","cycle":%d,"verdict":"%s","ok":%d,"fail":%d,"skip":%d,"faults":[%s]}\n' \
        "$(ts)" "$CYCLE" "$verdict" "$OK" "$FAIL" "$SKIP" "$faults_json" >> "$JSONL" 2>/dev/null || true

    # ---- snapshot ringkas (ditimpa tiap cycle) untuk dibaca/commit ----
    {
        printf '{"ts":"%s","cycle":%d,"verdict":"%s","ok":%d,"fail":%d,"skip":%d,"faults":[%s],' \
            "$(ts)" "$CYCLE" "$verdict" "$OK" "$FAIL" "$SKIP" "$faults_json"
        printf '"host":"%s","lan":"%s","victim_ip":"%s","router_ip":"%s"}\n' \
            "$(hostname)" "$LAN" "$VICTIM_IP" "$ROUTER_IP"
    } > "$LATEST_JSON" 2>/dev/null || true

    {
        echo "# SAGEDRAL Observer — snapshot"
        echo
        echo "- **Waktu:** $(ts) · host \`$(hostname)\` · cycle ${CYCLE}"
        echo "- **Verdict:** ${verdict}  (ok=${OK} fail=${FAIL} skip=${SKIP})"
        echo "- **Topologi:** LAN=\`${LAN}\` trunk · VIF88=\`${VIF88}\` · VIF20=\`${VIF20}\` · victim=\`${VICTIM_IP}\` · router=\`${ROUTER_IP}\`"
        if (( FAIL > 0 )); then
            echo "- **Layer-fault:** \`${faultstr}\`"
        else
            echo "- **Layer-fault:** _tidak ada — semua jalur sehat_ ✅"
        fi
        echo
        echo "| Status | Lapisan | Cek | Detail |"
        echo "|---|---|---|---|"
        for r in "${RESULTS[@]}"; do echo "$r"; done
    } > "$LATEST_MD" 2>/dev/null || true

    # Pemilik repo bisa git add/commit tanpa sudo.
    if [[ -n "$REPO_OWNER" ]]; then
        chown "$REPO_OWNER" "$LATEST_MD" "$LATEST_JSON" "$LOG" "$JSONL" 2>/dev/null || true
    fi
}

# ---- init log files ----
touch "$LOG" "$JSONL" 2>/dev/null || { echo "Tidak bisa menulis $LOG (butuh root?)" >&2; }
emit "### sagedral-observer start $(ts) interval=${INTERVAL}s oneshot=${ONESHOT}"
is_root || emit "### CATATAN: tidak dijalankan sebagai root -> cek NAT/nft/blocklist akan SKIP"

if [[ "$ONESHOT" == "1" ]]; then
    run_cycle
    exit 0
fi

# ---- systemd watchdog support (opsional) ----
if [[ -n "${NOTIFY_SOCKET:-}" ]] && have systemd-notify; then
    systemd-notify --ready 2>/dev/null || true
fi

trap 'emit "### sagedral-observer stop $(ts)"; exit 0' TERM INT

while true; do
    run_cycle
    [[ -n "${NOTIFY_SOCKET:-}" ]] && have systemd-notify && systemd-notify WATCHDOG=1 2>/dev/null || true
    sleep "$INTERVAL"
done

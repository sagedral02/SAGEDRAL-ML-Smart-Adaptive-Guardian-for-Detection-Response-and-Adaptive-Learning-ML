#!/bin/bash
# ==============================================================================
# SAGEDRAL-ML — Capture log sesi testing -> <repo>/sagedral-ml.log
# File hasil di-commit ke repo supaya agent di laptop lain bisa menganalisis &
# memperbaiki. Secret disensor otomatis.
#
#   sudo bash scripts/testing/capture_session.sh start "Sesi R2 #1"   # mulai sesi (+pcap lokal)
#   sudo bash scripts/testing/capture_session.sh mark  "S2 PortScan mulai"
#   sudo bash scripts/testing/capture_session.sh collect [--push]     # tulis sagedral-ml.log (sesi tetap jalan)
#   sudo bash scripts/testing/capture_session.sh stop    [--push]     # collect + akhiri sesi
#   sudo bash scripts/testing/capture_session.sh status
#
# Opsi env: NO_PCAP=1 (tanpa tcpdump), MAX_FLOW_LINES=4000, MAX_RAW_LINES=400
# pcap disimpan LOKAL di /var/lib/sagedral-ml/pcap/ (tidak di-commit).
# ==============================================================================
set -uo pipefail

ACTION="${1:-status}"; shift || true
PUSH=0; ARG=""
for a in "$@"; do [[ "$a" == "--push" ]] && PUSH=1 || ARG="${ARG:+$ARG }$a"; done

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${PROJECT_DIR}/sagedral-ml.log"
STATE_DIR=/var/lib/sagedral-ml/capture-session
STATE="${STATE_DIR}/state"; MARKS="${STATE_DIR}/marks"
PCAP_DIR=/var/lib/sagedral-ml/pcap
APP_LOG=/var/log/sagedral-ml.log
DB=/var/lib/sagedral-ml/sagedral.db
CFG=/etc/sagedral/config.toml
LAB_NETS='192\.168\.(88|20)\.'
MAX_FLOW_LINES="${MAX_FLOW_LINES:-4000}"; MAX_RAW_LINES="${MAX_RAW_LINES:-400}"

[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo."; exit 1; }
REPO_OWNER="$(stat -c '%U' "${PROJECT_DIR}")"
git_() { if [[ "${REPO_OWNER}" == root ]]; then git -C "${PROJECT_DIR}" "$@"; else sudo -u "${REPO_OWNER}" -H git -C "${PROJECT_DIR}" "$@"; fi; }
LAN="$(sed -n 's/^interface *= *"\(.*\)".*/\1/p' "${CFG}" 2>/dev/null | head -1)"

redact() {
    sed -E \
        -e 's/(([Pp]ass(word)?|[Tt]oken|[Ss]ecret|[Aa]pi[_-]?[Kk]ey|jwt[_-]?secret)["'\'' ]*[:=][ "'\'']*)[^ "'\'',}]+/\1***REDACTED***/g' \
        -e 's/(Bearer )[A-Za-z0-9._~+\/=-]+/\1***REDACTED***/g' \
        -e 's/(wpa_passphrase=).*/\1***REDACTED***/'
}
sec() { printf '\n\n==============================================================================\n## %s\n==============================================================================\n' "$1"; }
q()   { sqlite3 -header -column "${DB}" "$1" 2>&1; }

load_state() {
    [[ -f "${STATE}" ]] || { echo "Tidak ada sesi aktif. Mulai: sudo bash $0 start \"label\""; exit 1; }
    # shellcheck disable=SC1090
    source "${STATE}"
}

case "${ACTION}" in
start)
    if [[ -f "${STATE}" ]]; then echo "Sesi sudah aktif:"; cat "${STATE}"; exit 1; fi
    install -d -m 0750 "${STATE_DIR}" "${PCAP_DIR}"
    START_EPOCH="$(date +%s)"
    LABEL="${ARG:-Sesi testing $(date '+%Y-%m-%d %H:%M')}"
    PCAP_PID=""
    if [[ "${NO_PCAP:-0}" != 1 && -n "${LAN}" ]] && command -v tcpdump >/dev/null; then
        # Hanya traffic segmen lab (attacker<->victim), ring buffer 10 x 50 MB.
        nohup tcpdump -Z root -ni "${LAN}" -s 256 -C 50 -W 10 \
            -w "${PCAP_DIR}/session-${START_EPOCH}.pcap" \
            "net 192.168.20.0/24 or net 192.168.88.0/24" >/dev/null 2>&1 &
        PCAP_PID=$!
    fi
    # Posisi byte log aplikasi saat start: slice berbasis offset, kebal lompatan jam sistem.
    START_OFFSET="$(stat -c %s "${APP_LOG}" 2>/dev/null || echo 0)"
    START_INODE="$(stat -c %i "${APP_LOG}" 2>/dev/null || echo 0)"
    printf 'START_EPOCH=%q\nLABEL=%q\nPCAP_PID=%q\nSTART_OFFSET=%q\nSTART_INODE=%q\n' \
        "${START_EPOCH}" "${LABEL}" "${PCAP_PID}" "${START_OFFSET}" "${START_INODE}" > "${STATE}"
    printf '%s\t%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "START: ${LABEL}" > "${MARKS}"
    echo "[OK] Sesi dimulai $(date -d @"${START_EPOCH}" '+%H:%M:%S') — ${LABEL}"
    [[ -n "${PCAP_PID}" ]] && echo "     pcap lokal: ${PCAP_DIR}/session-${START_EPOCH}.pcap* (pid ${PCAP_PID})"
    exit 0 ;;
mark)
    load_state
    printf '%s\t%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "${ARG:-mark}" >> "${MARKS}"
    echo "[OK] marker: ${ARG:-mark}"; exit 0 ;;
status)
    if [[ -f "${STATE}" ]]; then
        load_state; echo "Sesi aktif sejak $(date -d @"${START_EPOCH}" '+%Y-%m-%d %H:%M:%S') — ${LABEL}"
        cat "${MARKS}"
        [[ -n "${PCAP_PID}" ]] && kill -0 "${PCAP_PID}" 2>/dev/null && echo "pcap: berjalan (pid ${PCAP_PID})"
    else echo "Tidak ada sesi aktif."; fi
    exit 0 ;;
collect|stop) load_state ;;
*) sed -n '2,17p' "$0"; exit 2 ;;
esac

# =============================================================== collect
END_EPOCH="$(date +%s)"
START_TS="$(date -d @"${START_EPOCH}" '+%Y-%m-%d %H:%M:%S')"
END_TS="$(date -d @"${END_EPOCH}" '+%Y-%m-%d %H:%M:%S')"
[[ "${ACTION}" == stop ]] && printf '%s\t%s\n' "${END_TS}" "STOP" >> "${MARKS}"

# Potongan log aplikasi selama sesi, berdasarkan offset byte (bukan jam —
# jam sistem pernah melompat sehingga timestamp log tidak monoton).
SLICE="$(mktemp)"; trap 'rm -f "${SLICE}"' EXIT
CUR_INODE="$(stat -c %i "${APP_LOG}")"; CUR_SIZE="$(stat -c %s "${APP_LOG}")"
SLICE_NOTE="offset ${START_OFFSET:-0} B"
if [[ "${CUR_INODE}" == "${START_INODE:-x}" && "${CUR_SIZE}" -ge "${START_OFFSET:-0}" ]]; then
    tail -c +"$(( ${START_OFFSET:-0} + 1 ))" "${APP_LOG}" > "${SLICE}"
else   # logrotate terjadi selama sesi: ambil sisa file lama + file baru
    SLICE_NOTE="log dirotasi selama sesi"
    { [[ -f "${APP_LOG}.1" ]] && tail -c +"$(( ${START_OFFSET:-0} + 1 ))" "${APP_LOG}.1"; cat "${APP_LOG}"; } > "${SLICE}"
fi
# Buang potongan baris pertama bila offset jatuh di tengah baris.
sed -i '1{/^[0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\} /!d}' "${SLICE}"
FUTURE="$(sqlite3 "${DB}" "select count(*) from alerts where timestamp > ${END_EPOCH};" 2>/dev/null)"

TMP="$(mktemp)"
{
echo "# SAGEDRAL-ML — LOG SESI TESTING (dibuat otomatis oleh scripts/testing/capture_session.sh)"
echo "# Untuk agent lain: baca RINGKASAN & ALERT dulu, lalu ERROR/WARNING. Temuan dicatat di peskiza.md §13.6."
echo "Label      : ${LABEL}"
echo "Rentang    : ${START_TS}  ->  ${END_TS}  ($(( (END_EPOCH-START_EPOCH)/60 )) menit)  [${ACTION}]"
echo "Host       : $(hostname)   Commit: $(git_ rev-parse --short HEAD) ($(git_ log -1 --format=%s | cut -c1-70))"
echo "Sensor     : capture=${LAN}  service=$(systemctl is-active sagedral-ml)  health=$(curl -s -m3 http://127.0.0.1:8000/healthz)"
echo "Sniffer    : $(grep -E 'PACKET_RX_RING started on|Auto-detected capture interface' "${APP_LOG}" | tail -1 | cut -c1-160)"
echo "Slice log  : ${SLICE_NOTE}"
[[ "${FUTURE:-0}" -gt 0 ]] && echo "PERINGATAN : ${FUTURE} alert di DB bertimestamp > waktu sekarang (jam sistem pernah melompat) — dikecualikan dari rentang."

sec "1. TIMELINE MARKER (jam mulai/selesai tiap skenario)"
cat "${MARKS}"

sec "2. RINGKASAN"
A_SQL="from alerts where timestamp >= ${START_EPOCH} and timestamp <= ${END_EPOCH}"
echo "Total alert           : $(sqlite3 "${DB}" "select count(*) ${A_SQL};")"
echo "Alert dari/ke lab     : $(sqlite3 "${DB}" "select count(*) ${A_SQL} and (src_ip like '192.168.88.%' or dst_ip like '192.168.20.%' or src_ip like '192.168.20.%');")"
echo "Baris log aplikasi    : $(wc -l < "${SLICE}")"
echo "Flow selesai (total)  : $(grep -c 'Flow timed out\|Flow .*queued' "${SLICE}")"
echo "Flow segmen lab       : $(grep 'queued' "${SLICE}" | grep -cE "${LAB_NETS}")"
echo "ERROR / WARNING       : $(grep -c '\[ERROR\]\|\[CRITICAL\]' "${SLICE}") / $(grep -c '\[WARNING\]' "${SLICE}")"
echo "Traceback             : $(grep -c '^Traceback' "${SLICE}")"
echo ""
echo "--- Alert per attack_type / action"
q "select attack_type, action_taken, severity, count(*) n, round(avg(final_score),3) avg_score, round(max(final_score),3) max_score ${A_SQL} group by 1,2,3 order by n desc;"
echo ""
echo "--- Alert per sumber -> tujuan (top 20)"
q "select src_ip, dst_ip, count(*) n, group_concat(distinct attack_type) types, group_concat(distinct action_taken) actions ${A_SQL} group by 1,2 order by n desc limit 20;"

sec "3. ALERT DETAIL (DB, urut waktu, max 500)"
q "select strftime('%H:%M:%S', timestamp, 'unixepoch', 'localtime') t, src_ip, src_port sp, dst_ip, dst_port dp, protocol pr, attack_type, severity sev, round(final_score,3) score, round(ml_anomaly_score,3) ml, action_taken action, substr(coalesce(signature_matched,''),1,60) signature ${A_SQL} order by timestamp limit 500;"

sec "4. BLOKIR (DB blocked_ips + nftables)"
q "select ip, datetime(blocked_at,'unixepoch','localtime') blocked, reason, blocked_by, is_active, datetime(auto_unblock_at,'unixepoch','localtime') auto_unblock from blocked_ips where (blocked_at >= ${START_EPOCH} and blocked_at <= ${END_EPOCH}) or is_active = 1 order by blocked_at;"
echo ""
nft list table inet sagedral 2>&1 | grep -A3 'set blocklist \|set blocknets ' | grep -v '^--'

sec "5. ERROR / CRITICAL / TRACEBACK (log aplikasi, dengan konteks)"
grep -nE '\[ERROR\]|\[CRITICAL\]|^Traceback|^[A-Za-z]+Error:' "${SLICE}" | head -300
echo ""
echo "--- journal (stderr service) error"
journalctl -u sagedral-ml --since "@${START_EPOCH}" --no-pager -p err 2>&1 | tail -100

sec "6. WARNING (dikelompokkan)"
grep '\[WARNING\]' "${SLICE}" | cut -c25- | sed -E 's/\(restart #[0-9]+\)/(restart #N)/' | sort | uniq -c | sort -rn | head -60

sec "7. KEPUTUSAN DETEKSI & IPS (detection/decision/ips/pipeline)"
grep -E 'sagedral_ml\.(detection|ips|core\.pipeline|adaptive)' "${SLICE}" | tail -1000

sec "8. FLOW SEGMEN LAB (192.168.88.x / 192.168.20.x, max ${MAX_FLOW_LINES} baris terakhir)"
grep -E "${LAB_NETS}" "${SLICE}" | grep -vE 'sagedral_ml\.(detection|ips)' | tail -n "${MAX_FLOW_LINES}"

sec "9. NOISE (flow non-lab per port tujuan, top 15)"
grep 'queued' "${SLICE}" | grep -vE "${LAB_NETS}" \
  | sed -nE "s/.*queued: \('([^']+)', '([^']+)', ([0-9]+), ([0-9]+), ([0-9]+)\).*/\4\/\5/p" \
  | sort | uniq -c | sort -rn | head -15 | sed 's/^/  /;s/\/6$/\/tcp/;s/\/17$/\/udp/;s/\/1$/\/icmp/'

sec "10. STATE SISTEM SAAT COLLECT"
echo "--- config aktif ([capture] [ml] [decision] [ips])"
awk '/^\[/{p=($0 ~ /^\[(capture|ml|decision|ips)\]$/)} p' "${CFG}"
echo ""
echo "--- lab_prepare check"
bash "${PROJECT_DIR}/scripts/testing/lab_prepare.sh" check 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'OK|FAIL|WARN|SIAP|gagal'
echo ""
echo "--- service"
systemctl show sagedral-ml -p ActiveState,SubState,NRestarts,MemoryCurrent,CPUUsageNSec,ExecMainStartTimestamp
echo ""
echo "--- iptables FORWARD / SAGEDRAL-LAB counters"
iptables -L FORWARD -n -v --line-numbers 2>&1 | head -8
iptables -L SAGEDRAL-LAB -n -v 2>&1
echo ""
echo "--- nft counters (drop)"
nft list table inet sagedral 2>&1 | grep -E 'chain|drop' | head -20
echo ""
echo "--- victim AP"
iw dev "$(ls /sys/class/net | grep -m1 '^wl')" station dump 2>/dev/null | grep -E 'Station|signal:|rx bytes|tx bytes|connected time'
cat /var/lib/misc/dnsmasq.leases 2>/dev/null

sec "11. LOG MENTAH TERAKHIR (${MAX_RAW_LINES} baris)"
tail -n "${MAX_RAW_LINES}" "${SLICE}"
} 2>&1 | redact > "${TMP}"

install -m 0644 -o "${REPO_OWNER}" -g "$(id -gn "${REPO_OWNER}")" "${TMP}" "${OUT}"; rm -f "${TMP}"
echo "[OK] ${OUT} ditulis ($(du -h "${OUT}" | cut -f1), $(wc -l < "${OUT}") baris)."

if [[ "${ACTION}" == stop ]]; then
    [[ -n "${PCAP_PID:-}" ]] && kill "${PCAP_PID}" 2>/dev/null && echo "     pcap dihentikan: ${PCAP_DIR}/session-${START_EPOCH}.pcap*"
    mv "${MARKS}" "${STATE_DIR}/marks-${START_EPOCH}.done" 2>/dev/null; rm -f "${STATE}"
    echo "[OK] Sesi diakhiri."
fi

if [[ ${PUSH} -eq 1 ]]; then
    git_ add sagedral-ml.log
    git_ commit -q -m "test(log): sagedral-ml.log ${ACTION} — ${LABEL}" && echo "[OK] commit dibuat."
    git_ pull -q --rebase origin "$(git_ rev-parse --abbrev-ref HEAD)" && git_ push -q && echo "[OK] Di-push. Agent lain: git pull" \
        || echo "[WARN] push gagal — push manual dari VSCode."
fi

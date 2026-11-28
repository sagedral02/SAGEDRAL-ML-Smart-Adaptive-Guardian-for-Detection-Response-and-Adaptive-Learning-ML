#!/bin/bash
# ==============================================================================
# Catat temuan testing + cuplikan log ke peskiza.md (§13.5 & §13.6), lalu
# commit & push supaya instance di device lain cukup `git pull`.
#
# Pemakaian:
#   bash scripts/testing/report_finding.sh \
#       --role LNX --scenario "SYN Flood" --status FAIL --severity high \
#       --msg "Alert muncul tapi paket tidak di-drop" \
#       [--journal 80] [--alerts 20] [--log-file /path/log.txt] [--cmd "iptables -L FORWARD -n -v"] \
#       [--push]
#
#   --role      LNX | WIN (instance pencatat)
#   --status    PASS | FAIL | PARTIAL | INFO
#   --severity  low | medium | high | critical   (default: medium)
#   --journal N lampirkan N baris terakhir journalctl -u sagedral-ml (Linux)
#   --alerts N  lampirkan N alert terakhir (sagedral-ml alerts list)
#   --log-file  lampirkan isi file (maks 200 baris terakhir); boleh diulang
#   --cmd       jalankan perintah & lampirkan outputnya; boleh diulang
#   --push      git commit + push otomatis
# Secret (password/token/Bearer/api_key) otomatis disensor dari lampiran.
# ==============================================================================
set -euo pipefail

ROLE=""; SCENARIO=""; STATUS=""; SEVERITY="medium"; MSG=""
JOURNAL=0; ALERTS=0; PUSH=0
LOG_FILES=(); CMDS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --role)     ROLE="${2^^}"; shift 2 ;;
        --scenario) SCENARIO="$2"; shift 2 ;;
        --status)   STATUS="${2^^}"; shift 2 ;;
        --severity) SEVERITY="${2,,}"; shift 2 ;;
        --msg)      MSG="$2"; shift 2 ;;
        --journal)  JOURNAL="$2"; shift 2 ;;
        --alerts)   ALERTS="$2"; shift 2 ;;
        --log-file) LOG_FILES+=("$2"); shift 2 ;;
        --cmd)      CMDS+=("$2"); shift 2 ;;
        --push)     PUSH=1; shift ;;
        -h|--help)  sed -n '2,22p' "$0"; exit 0 ;;
        *) echo "Opsi tidak dikenal: $1" >&2; exit 2 ;;
    esac
done

die() { echo "[ERROR] $1" >&2; exit 1; }
[[ "${ROLE}" =~ ^(LNX|WIN)$ ]] || die "--role harus LNX atau WIN"
[[ "${STATUS}" =~ ^(PASS|FAIL|PARTIAL|INFO)$ ]] || die "--status harus PASS|FAIL|PARTIAL|INFO"
[[ "${SEVERITY}" =~ ^(low|medium|high|critical)$ ]] || die "--severity harus low|medium|high|critical"
[[ -n "${SCENARIO}" && -n "${MSG}" ]] || die "--scenario dan --msg wajib diisi"

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DOC="${PROJECT_DIR}/peskiza.md"
[[ -f "${DOC}" ]] || die "peskiza.md tidak ditemukan di ${PROJECT_DIR}"
FINDINGS_HDR="### 13.6 Temuan Testing"
grep -qF "${FINDINGS_HDR}" "${DOC}" || die "Bagian '${FINDINGS_HDR}' tidak ada di peskiza.md"

# Sinkron dulu agar nomor temuan tidak bentrok dengan device lain.
if [[ ${PUSH} -eq 1 ]]; then
    git -C "${PROJECT_DIR}" pull --rebase --autostash -q || die "git pull gagal; selesaikan konflik dulu."
fi

LAST_ID="$(grep -oE '^#### F-[0-9]{3}' "${DOC}" | grep -oE '[0-9]{3}' | sort -n | tail -1 || true)"
ID="$(printf 'F-%03d' $((10#${LAST_ID:-0} + 1)))"
DATE="$(date '+%Y-%m-%d')"; TIME="$(date '+%H:%M')"
REV="$(git -C "${PROJECT_DIR}" rev-parse --short HEAD 2>/dev/null || echo '?')"

redact() {
    sed -E \
        -e 's/(([Pp]ass(word)?|[Tt]oken|[Ss]ecret|[Aa]pi[_-]?[Kk]ey)["'\'' ]*[:=][ "'\'']*)[^ "'\'',}]+/\1***REDACTED***/g' \
        -e 's/(Bearer )[A-Za-z0-9._~+\/=-]+/\1***REDACTED***/g' \
        -e 's/(wpa_passphrase=).*/\1***REDACTED***/'
}

ATTACH="$(mktemp)"; trap 'rm -f "${ATTACH}"' EXIT
attach() {  # $1 = judul, stdin = isi
    { echo ""; echo "**${1}**"; echo '```text'; redact | tail -n 200; echo '```'; } >> "${ATTACH}"
}
if [[ "${JOURNAL}" -gt 0 ]] && command -v journalctl >/dev/null; then
    journalctl -u sagedral-ml -n "${JOURNAL}" --no-pager 2>&1 | attach "journalctl -u sagedral-ml (${JOURNAL} baris)" || true
fi
if [[ "${ALERTS}" -gt 0 ]] && command -v sagedral-ml >/dev/null; then
    sagedral-ml alerts list --limit "${ALERTS}" 2>&1 | attach "sagedral-ml alerts list --limit ${ALERTS}" || true
fi
for f in "${LOG_FILES[@]+"${LOG_FILES[@]}"}"; do
    if [[ -r "$f" ]]; then attach "file: $f" < "$f"; else echo "[WARN] tidak bisa baca $f" >&2; fi
done
for c in "${CMDS[@]+"${CMDS[@]}"}"; do
    bash -c "$c" 2>&1 | attach "\$ $c" || true
done

case "${STATUS}" in PASS) ICON="✅";; FAIL) ICON="❌";; PARTIAL) ICON="⚠️";; *) ICON="ℹ️";; esac

ENTRY="$(mktemp)"; trap 'rm -f "${ATTACH}" "${ENTRY}"' EXIT
{
    echo ""
    echo "#### ${ID} ${ICON} ${STATUS} — ${SCENARIO}"
    echo "- **Waktu:** ${DATE} ${TIME} · **Oleh:** ${ROLE} · **Severity:** ${SEVERITY} · **Commit:** \`${REV}\`"
    echo "- **Status tindak lanjut:** OPEN"
    echo "- **Temuan:** ${MSG}"
    if [[ -s "${ATTACH}" ]]; then
        echo ""
        echo "<details><summary>Log / bukti</summary>"
        cat "${ATTACH}"
        echo ""
        echo "</details>"
    fi
} > "${ENTRY}"

LOGLINE="- \`[${DATE}] [${ROLE}]\` **${ID}** ${ICON} ${STATUS} (${SEVERITY}) — ${SCENARIO}: ${MSG} → detail di §13.6."

# §13.5 = baris log ringkas (disisipkan tepat sebelum header §13.6);
# §13.6 = blok temuan lengkap (ditambahkan di akhir file).
TMP="$(mktemp)"
awk -v hdr="${FINDINGS_HDR}" -v line="${LOGLINE}" '
    /^[[:space:]]*$/ && !done { blanks++; next }          # tahan baris kosong
    $0 == hdr && !done      { print line; done=1 }      # sisip sebelum blank+header
    { for (; blanks > 0; blanks--) print ""; print }
    END { for (; blanks > 0; blanks--) print "" }
' "${DOC}" > "${TMP}"
cat "${ENTRY}" >> "${TMP}"
cat "${TMP}" > "${DOC}"; rm -f "${TMP}"

echo "[OK] ${ID} dicatat di peskiza.md (§13.5 + §13.6)."

if [[ ${PUSH} -eq 1 ]]; then
    git -C "${PROJECT_DIR}" add peskiza.md
    git -C "${PROJECT_DIR}" commit -q -m "test(peskiza): ${ID} ${STATUS} ${SCENARIO} [${ROLE}]"
    git -C "${PROJECT_DIR}" push -q && echo "[OK] Di-push. Device lain: git pull"
else
    echo "Belum di-push. Kirim: git add peskiza.md && git commit -m 'test(peskiza): ${ID}' && git push"
fi

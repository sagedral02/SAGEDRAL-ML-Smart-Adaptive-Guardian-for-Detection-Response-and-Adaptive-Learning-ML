#!/bin/bash
# ==============================================================================
# SAGEDRAL-ML Updater
# Tarik versi terbaru dari GitHub lalu terapkan ke instalasi yang sudah ada
# (hasil scripts/install.sh). Config, database, model & log TIDAK disentuh,
# selain backup otomatis + migrasi skema.
#
# Pemakaian:
#   sudo bash scripts/update.sh                # pull + update + restart
#   sudo bash scripts/update.sh --branch dev   # pull dari branch lain
#   sudo bash scripts/update.sh --no-pull      # terapkan kode lokal saja
#   sudo bash scripts/update.sh --full-deps    # paksa reinstall dependency
#   sudo bash scripts/update.sh --no-restart   # jangan restart service
#   sudo bash scripts/update.sh --no-backup    # lewati backup pre-update
#   sudo bash scripts/update.sh --retrain      # latih ulang model setelah update
#   sudo bash scripts/update.sh --auto         # mode timer: diam bila tidak ada commit baru
#
# Auto-update (selaras otomatis dengan push agent lain):
#   sudo bash scripts/update.sh --install-timer    # cek GitHub tiap 5 menit
#   sudo bash scripts/update.sh --remove-timer
#   sudo touch /etc/sagedral/auto-update.pause     # tahan auto-update saat sesi uji
#   sudo rm    /etc/sagedral/auto-update.pause     # lanjutkan
# ==============================================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

BRANCH=""
DO_PULL=1; FULL_DEPS=0; DO_RESTART=1; DO_BACKUP=1; DO_RETRAIN=0; AUTO=0; TIMER=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --branch)     BRANCH="${2:?--branch butuh nama branch}"; shift 2 ;;
        --no-pull)    DO_PULL=0; shift ;;
        --full-deps)  FULL_DEPS=1; shift ;;
        --no-restart) DO_RESTART=0; shift ;;
        --no-backup)  DO_BACKUP=0; shift ;;
        --retrain)    DO_RETRAIN=1; shift ;;
        --auto)       AUTO=1; shift ;;
        --install-timer) TIMER=install; shift ;;
        --remove-timer)  TIMER=remove; shift ;;
        -h|--help)    sed -n '2,24p' "$0"; exit 0 ;;
        *) error "Opsi tidak dikenal: $1 (lihat --help)" ;;
    esac
done

[[ $EUID -ne 0 ]] && error "Updater harus dijalankan sebagai root (sudo bash scripts/update.sh)"

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_ROOT=/opt/sagedral-ml
VENV_PYTHON="${INSTALL_ROOT}/venv/bin/python"
SAG_CLI=/usr/local/bin/sagedral-ml
UNIT_SRC="${PROJECT_DIR}/systemd/sagedral-ml.service"
UNIT_DST=/etc/systemd/system/sagedral-ml.service
UPDATE_LOG=/var/log/sagedral-ml-update.log
TS="$(date '+%Y%m%d-%H%M%S')"
PAUSE_FILE=/etc/sagedral/auto-update.pause

# ------------------------------------------------------- timer management
if [[ "${TIMER}" == "install" ]]; then
    sed "s|@PROJECT_DIR@|${PROJECT_DIR}|g" "${PROJECT_DIR}/systemd/sagedral-ml-update.service" \
        > /etc/systemd/system/sagedral-ml-update.service
    cp "${PROJECT_DIR}/systemd/sagedral-ml-update.timer" /etc/systemd/system/sagedral-ml-update.timer
    systemctl daemon-reload
    systemctl enable --now sagedral-ml-update.timer
    info "Auto-update aktif. Jadwal: $(systemctl list-timers sagedral-ml-update.timer --no-pager | sed -n 2p)"
    info "Log: journalctl -u sagedral-ml-update -f   |   pause: sudo touch ${PAUSE_FILE}"
    exit 0
elif [[ "${TIMER}" == "remove" ]]; then
    systemctl disable --now sagedral-ml-update.timer 2>/dev/null || true
    rm -f /etc/systemd/system/sagedral-ml-update.{service,timer}
    systemctl daemon-reload
    info "Auto-update dinonaktifkan."
    exit 0
fi

[[ -x "${VENV_PYTHON}" ]] || error "Instalasi tidak ditemukan di ${INSTALL_ROOT}. Jalankan dulu: sudo bash install.sh"
[[ -d "${PROJECT_DIR}/.git" ]] || error "${PROJECT_DIR} bukan git repository."

# Operasi git dijalankan sebagai pemilik repo (bukan root) agar .git tidak
# berubah kepemilikan dan kredensial/SSH key milik user yang dipakai.
REPO_OWNER="$(stat -c '%U' "${PROJECT_DIR}")"
as_owner() { if [[ "${REPO_OWNER}" == "root" ]]; then "$@"; else sudo -u "${REPO_OWNER}" -H "$@"; fi; }
git_() { as_owner git -C "${PROJECT_DIR}" "$@"; }

# ---------------------------------------------------- auto mode pre-check
# Tanpa commit baru di origin: keluar diam-diam (tidak ada backup/restart).
if [[ ${AUTO} -eq 1 ]]; then
    [[ -f "${PAUSE_FILE}" ]] && { echo "auto-update di-pause (${PAUSE_FILE})"; exit 0; }
    A_BRANCH="${BRANCH:-$(git_ rev-parse --abbrev-ref HEAD)}"
    git_ fetch -q --prune origin "${A_BRANCH}" || { echo "fetch gagal (offline?)"; exit 0; }
    BEHIND="$(git_ rev-list --count "HEAD..origin/${A_BRANCH}")"
    [[ "${BEHIND}" -eq 0 ]] && exit 0
    if [[ -n "$(git_ status --porcelain --untracked-files=no)" ]]; then
        echo "origin/${A_BRANCH} punya ${BEHIND} commit baru, tapi ada perubahan lokal belum di-commit -> skip."; exit 0
    fi
    if [[ "$(git_ rev-list --count "origin/${A_BRANCH}..HEAD")" -gt 0 ]]; then
        echo "Lokal punya commit belum di-push & origin punya ${BEHIND} commit baru -> rebase."
        PRE_REV="$(git_ rev-parse HEAD)"
        git_ rebase -q "origin/${A_BRANCH}" || { git_ rebase --abort; echo "Rebase konflik -> skip, selesaikan manual."; exit 1; }
        DO_PULL=0
    fi
fi

# Semua output juga disimpan ke log update.
exec > >(tee -a "${UPDATE_LOG}") 2>&1
echo ""
echo "================================================"
echo "  SAGEDRAL-ML Updater — $(date '+%Y-%m-%d %H:%M:%S')"
echo "================================================"

systemd_ok() { [[ -d /run/systemd/system ]]; }
svc_active() { systemd_ok && systemctl is-active --quiet sagedral-ml; }

OLD_REV="${PRE_REV:-$(git_ rev-parse HEAD)}"
info "Versi terpasang: $(git_ log -1 --format='%h %s' "${OLD_REV}")"

# ------------------------------------------------------------------ 1. Pull
if [[ ${DO_PULL} -eq 1 ]]; then
    if [[ -n "$(git_ status --porcelain --untracked-files=no)" ]]; then
        git_ status --short --untracked-files=no
        error "Ada perubahan lokal yang belum di-commit. Commit/stash dulu (git stash), lalu ulangi."
    fi
    CUR_BRANCH="$(git_ rev-parse --abbrev-ref HEAD)"
    BRANCH="${BRANCH:-${CUR_BRANCH}}"
    [[ "${BRANCH}" != "HEAD" ]] || error "Repo dalam detached HEAD; pakai --branch <nama>."
    info "Mengambil update dari origin/${BRANCH}..."
    git_ fetch --prune origin "${BRANCH}"
    if [[ "${BRANCH}" != "${CUR_BRANCH}" ]]; then
        git_ checkout "${BRANCH}"
    fi
    git_ merge --ff-only "origin/${BRANCH}" \
        || error "Tidak bisa fast-forward (branch lokal menyimpang dari origin/${BRANCH}). Selesaikan manual."
else
    warn "--no-pull: memakai kode lokal apa adanya."
fi

NEW_REV="$(git_ rev-parse HEAD)"
if [[ "${OLD_REV}" == "${NEW_REV}" ]]; then
    info "Kode sudah versi terbaru ($(git_ rev-parse --short HEAD))."
else
    info "Update ${OLD_REV:0:7} -> ${NEW_REV:0:7}:"
    git_ --no-pager log --oneline "${OLD_REV}..${NEW_REV}" | sed 's/^/    /'
fi
changed() { [[ "${OLD_REV}" != "${NEW_REV}" ]] && ! git_ diff --quiet "${OLD_REV}" "${NEW_REV}" -- "$@"; }

# ---------------------------------------------------------------- 2. Backup
if [[ ${DO_BACKUP} -eq 1 ]]; then
    install -d -m 0770 /var/lib/sagedral-ml/backups
    BK="/var/lib/sagedral-ml/backups/pre-update-${TS}.tar.gz"
    info "Backup config + database -> ${BK}"
    if SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml "${SAG_CLI}" backup create --output "${BK}"; then
        # Simpan 5 backup pre-update terakhir saja.
        ls -1t /var/lib/sagedral-ml/backups/pre-update-*.tar.gz 2>/dev/null | tail -n +6 | xargs -r rm -f
    else
        warn "Backup gagal; lanjut update (pakai --no-backup untuk menyembunyikan peringatan ini)."
    fi
fi

# ------------------------------------------------- 2b. Code the service reads
# Repo under /home or /root is unreadable for the 'sagedral' service user
# (ProtectHome=true, F-001) -> keep a synced copy in /opt/sagedral-ml/src.
SOURCE_DIR="${PROJECT_DIR}"
if [[ "${PROJECT_DIR}" == /home/* || "${PROJECT_DIR}" == /root/* ]]; then
    SOURCE_DIR="${INSTALL_ROOT}/src"
    bash "${PROJECT_DIR}/scripts/sync_source.sh" "${PROJECT_DIR}" "${SOURCE_DIR}"
fi
PKG_EXTRAS=""
grep -Eq '^[[:space:]]*backend[[:space:]]*=[[:space:]]*"postgres(ql)?"' /etc/sagedral/config.toml 2>/dev/null && PKG_EXTRAS="[postgres]"

# ----------------------------------------------------------- 3. Dependencies
if [[ ${FULL_DEPS} -eq 1 ]] || changed requirements.txt pyproject.toml setup.py setup.cfg; then
    info "Dependency berubah -> install ulang requirements & package..."
    "${VENV_PYTHON}" -m pip install --upgrade pip setuptools wheel -q
    "${VENV_PYTHON}" -m pip install -r "${PROJECT_DIR}/requirements.txt"
    "${VENV_PYTHON}" -m pip install -e "${SOURCE_DIR}${PKG_EXTRAS}"
else
    info "Dependency tidak berubah (pakai --full-deps untuk memaksa)."
    # Editable install must point at SOURCE_DIR (an older install may point into /home).
    if [[ ! -x "${INSTALL_ROOT}/venv/bin/sagedral-ml" ]] \
        || ! "${VENV_PYTHON}" -c "import sagedral_ml,sys; sys.exit(0 if sagedral_ml.__file__.startswith('${SOURCE_DIR}/') else 1)" 2>/dev/null; then
        "${VENV_PYTHON}" -m pip install -q --no-deps -e "${SOURCE_DIR}"
    fi
fi
ln -sfnT "${INSTALL_ROOT}/venv/bin/sagedral-ml" "${SAG_CLI}"

# --------------------------------------------------------- 4. Stop service
WAS_ACTIVE=0
if svc_active; then
    WAS_ACTIVE=1
    if [[ ${DO_RESTART} -eq 1 ]]; then
        info "Menghentikan service untuk migrasi..."
        systemctl stop sagedral-ml
    fi
fi

# ----------------------------------------------------------- 5. Migrations
info "Menjalankan migrasi database (alembic upgrade head)..."
SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml "${SAG_CLI}" database migrate \
    || warn "Migrasi gagal; service tetap mencoba compatibility migration saat start. Cek log di atas."
chown -R sagedral:sagedral /var/lib/sagedral-ml 2>/dev/null || true

# ------------------------------------------------------ 6. Config validate
info "Validasi config /etc/sagedral/config.toml..."
SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml "${SAG_CLI}" config validate \
    || error "Config tidak valid setelah update. Perbaiki config lalu: sudo systemctl start sagedral-ml"

# ------------------------------------------------------- 7. Model (opsional)
if [[ ${DO_RETRAIN} -eq 1 ]]; then
    info "Melatih ulang model (--retrain)..."
    SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml "${SAG_CLI}" model init --force || warn "Retrain gagal."
    chown -R sagedral:sagedral /var/lib/sagedral-ml
fi

# ---------------------------------------------- 8. systemd unit & logrotate
if [[ -f "${PROJECT_DIR}/scripts/logrotate.conf" ]]; then
    cp "${PROJECT_DIR}/scripts/logrotate.conf" /etc/logrotate.d/sagedral-ml
fi
if systemd_ok && [[ -f "${UNIT_SRC}" ]] && ! cmp -s "${UNIT_SRC}" "${UNIT_DST}"; then
    UNIT_USER="$(sed -n 's/^User=//p' "${UNIT_SRC}" | head -1)"
    UNIT_USER="${UNIT_USER:-root}"
    UNIT_OK=1
    # Unit hardened berjalan sebagai user non-root dengan ProtectHome. Pastikan
    # user itu benar-benar bisa mengimpor kode (editable install menunjuk ke repo).
    if [[ "${UNIT_USER}" != "root" ]]; then
        if ! (cd / && runuser -u "${UNIT_USER}" -- "${VENV_PYTHON}" -c "import sagedral_ml") 2>/dev/null; then
            warn "User '${UNIT_USER}' tidak bisa mengimpor sagedral_ml dari ${SOURCE_DIR} (cek permission)."
            UNIT_OK=0
        fi
    fi
    if [[ ${UNIT_OK} -eq 1 ]]; then
        cp "${UNIT_DST}" "${UNIT_DST}.bak-${TS}" 2>/dev/null || true
        cp "${UNIT_SRC}" "${UNIT_DST}"
        info "Unit systemd diperbarui (backup: ${UNIT_DST}.bak-${TS})."
    else
        warn "Unit systemd LAMA dipertahankan agar service tidak mati."
        warn "Solusi: clone repo ke /opt/sagedral-ml/src (bisa dibaca user ${UNIT_USER}), lalu jalankan install.sh dari sana."
    fi
fi
systemd_ok && systemctl daemon-reload

# ------------------------------------------------- 9. Start + health check
if [[ ${DO_RESTART} -eq 0 ]]; then
    warn "--no-restart: service tidak di-restart. Jalankan manual: sudo systemctl restart sagedral-ml"
elif systemd_ok; then
    if [[ ${WAS_ACTIVE} -eq 1 ]] || systemctl is-enabled --quiet sagedral-ml 2>/dev/null; then
        info "Menjalankan service..."
        systemctl start sagedral-ml
        HEALTHY=0
        for _ in $(seq 1 30); do
            if "${SAG_CLI}" health >/dev/null 2>&1; then HEALTHY=1; break; fi
            systemctl is-failed --quiet sagedral-ml && break
            sleep 2
        done
        if [[ ${HEALTHY} -eq 1 ]]; then
            info "Service ACTIVE & /healthz OK ✅"
        else
            journalctl -u sagedral-ml -n 30 --no-pager || true
            echo ""
            warn "Service tidak sehat setelah update."
            warn "Rollback kode : sudo -u ${REPO_OWNER} git -C ${PROJECT_DIR} checkout ${OLD_REV:0:7} && sudo bash scripts/update.sh --no-pull"
            [[ ${DO_BACKUP} -eq 1 ]] && warn "Restore data  : sudo sagedral-ml backup restore --source ${BK:-<backup>} --confirm"
            warn "INGAT: jika NFQUEUE aktif & service mati, internet putus -> sudo iptables -D FORWARD 1"
            exit 1
        fi
    else
        info "Service tidak aktif/enabled sebelum update; tidak dijalankan."
    fi
else
    warn "Bukan systemd (WSL/container). Restart manual: sudo sagedral-ml stop && sudo sagedral-ml start"
fi

# ------------------------------------------------- 9b. Refresh observer service
# Perbarui skrip observer + pastikan service aktif (snapshot ke folder repo).
if [[ -f "${PROJECT_DIR}/scripts/install_observer.sh" ]]; then
    info "Menyegarkan service sagedral-observer..."
    bash "${PROJECT_DIR}/scripts/install_observer.sh" "${PROJECT_DIR}" \
        || warn "install_observer melaporkan masalah (non-fatal)."
fi

echo ""
echo -e "${GREEN}================================================${NC}"
echo -e "${GREEN}  Update selesai: $(git_ log -1 --format='%h %s')${NC}"
echo -e "${GREEN}================================================${NC}"
echo "Log update : ${UPDATE_LOG}"
echo "Status     : sagedral-ml status   |   journalctl -u sagedral-ml -f"

#!/bin/bash
# SAGEDRAL-ML Automated Installer Script
# v1.1.0 — One-run installer: PostgreSQL native (default for production) or
#          SQLite (--db sqlite, dev/zero-setup). See peskiza.md sec17.E/18.B#1.
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info() { echo -e "${GREEN}[INFO]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }
# Running as root from the user's checkout must not leave root-owned
# __pycache__ dirs behind (they break pytest/compileall for the repo owner).
export PYTHONDONTWRITEBYTECODE=1
# Predictable permissions regardless of the caller's umask (sudo may pass 077):
# venv/code must be readable by the 'sagedral' service user.
umask 022
# Never die silently: report the failing line/command for any set -e abort.
trap 'rc=$?; echo -e "${RED}[ERROR]${NC} install.sh aborted (exit ${rc}) at line ${LINENO}: ${BASH_COMMAND}" >&2' ERR

# --db postgres (default, production) | --db sqlite (dev, zero-setup)
#
# Modular network config (so the same build drops onto any network: install ->
# train -> adaptive train). All optional; interface auto-detects at runtime when
# left blank, and a fresh interactive install also prompts for it:
#   --interface=eth1                         capture interface
#   --whitelist=127.0.0.1,::1,10.0.0.5       never BLOCKED (still alerts)
#   --ignored=10.0.0.1,10.0.0.254            infrastructure never alerted/blocked
#   --alert-threshold=0.5  --block-threshold=0.7
DB_BACKEND="postgres"
CAP_INTERFACE=""; WHITELIST=""; IGNORED=""; ALERT_TH=""; BLOCK_TH=""
ARGS=("$@")
for ((i = 0; i < ${#ARGS[@]}; i++)); do
    case "${ARGS[$i]}" in
        --db=*) DB_BACKEND="${ARGS[$i]#--db=}" ;;
        --db)
            if [[ $((i + 1)) -lt ${#ARGS[@]} ]]; then
                DB_BACKEND="${ARGS[$((i + 1))]}"
            fi
            ;;
        --interface=*) CAP_INTERFACE="${ARGS[$i]#--interface=}" ;;
        --whitelist=*) WHITELIST="${ARGS[$i]#--whitelist=}" ;;
        --ignored=*)   IGNORED="${ARGS[$i]#--ignored=}" ;;
        --alert-threshold=*) ALERT_TH="${ARGS[$i]#--alert-threshold=}" ;;
        --block-threshold=*) BLOCK_TH="${ARGS[$i]#--block-threshold=}" ;;
    esac
done
case "$DB_BACKEND" in
    postgres|postgresql) DB_BACKEND="postgresql" ;;
    sqlite) DB_BACKEND="sqlite" ;;
    *) error "Invalid --db value '$DB_BACKEND' (expected: postgres | sqlite)" ;;
esac

echo "================================================"
echo "  SAGEDRAL-ML Installer v1.1.0"
echo "  Smart Adaptive Guardian (NIDPS)"
echo "  Compatibility: Python >= 3.8 (tested Py3.8.10)"
echo "  Database backend: ${DB_BACKEND} $( [[ "$DB_BACKEND" == "postgresql" ]] && echo '(production default)' || echo '(dev/zero-setup)' )"
echo "================================================"

# 1. Root privilege check
[[ $EUID -ne 0 ]] && error "Installer must be run as root (use: sudo bash scripts/install.sh)"

# 2. Python version pre-flight check
info "Checking Python version..."
if command -v python3 &>/dev/null; then
    PY_VER=$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || echo "0.0.0")
    PY_MAJ=$(python3 -c 'import sys; print(sys.version_info[0])' 2>/dev/null || echo 0)
    PY_MIN=$(python3 -c 'import sys; print(sys.version_info[1])' 2>/dev/null || echo 0)
    info "Detected python3 version: ${PY_VER}"
    if [[ "$PY_MAJ" -lt 3 ]] || [[ "$PY_MIN" -lt 8 ]]; then
        error "SAGEDRAL-ML requires Python >= 3.8. Detected ${PY_VER}. Install python3.8+ and try again."
    fi
else
    error "python3 command not found. Please install python3 first."
fi

# 3. Install system dependencies
info "Installing system dependencies (python3-dev, libpcap, nftables, build-essential)..."
if command -v apt-get &>/dev/null; then
    warn "If apt reports Temporary failure resolving, fix DNS/network access before continuing."
    if ! DEBIAN_FRONTEND=noninteractive apt-get update -qq; then
        warn "apt update failed; DNS/network diagnostic follows:"
        getent hosts archive.ubuntu.com security.ubuntu.com 2>/dev/null || true
        warn "Continuing with cached apt indexes; retry if dependency installation fails."
    fi
    # build-essential + python3-dev Wajib untuk compile lightgbm/numpy/scikit-learn C extensions di Py3.8
    apt-get install -y --no-install-recommends \
        python3-venv \
        python3-pip \
        python3-dev \
        python3-setuptools \
        build-essential \
        libpcap-dev \
        nftables \
        tcpdump \
        libgomp1 \
        ca-certificates \
        curl \
        rsync \
        sqlite3
elif command -v yum &>/dev/null; then
    yum install -y python3-pip python3-devel libpcap-devel nftables tcpdump gcc gcc-c++ libgomp sqlite rsync curl
fi

# 3b. PostgreSQL native (apt), NOT Docker — idempotent. See peskiza.md sec17.E.
PG_SECRET_FILE="/etc/sagedral/db.secret"
PG_DB_NAME="sagedral"
PG_ROLE_NAME="sagedral"
if [[ "$DB_BACKEND" == "postgresql" ]]; then
    info "Installing PostgreSQL (native apt package, not Docker)..."
    if command -v apt-get &>/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            postgresql postgresql-contrib libpq-dev postgresql-client
    elif command -v yum &>/dev/null; then
        yum install -y postgresql-server postgresql-contrib postgresql-devel
        [[ -f /var/lib/pgsql/data/PG_VERSION ]] || postgresql-setup --initdb || true
    else
        error "No supported package manager found to install PostgreSQL (need apt-get or yum)."
    fi

    systemctl enable --now postgresql || systemctl enable --now postgresql.service || \
        error "Could not start the postgresql systemd service."

    # Run a command as the 'postgres' OS user. runuser (util-linux) instead of
    # sudo: works where sudo is sudo-rs (Ubuntu 26.04+), minimal images without
    # sudo, and WSL. cd / because postgres cannot enter the repo under /home
    # (psql then fails or warns "could not change directory").
    as_postgres() {
        if command -v runuser &>/dev/null; then
            (cd / && runuser -u postgres -- "$@")
        else
            (cd / && sudo -u postgres "$@")
        fi
    }

    # Wait for PostgreSQL to accept local connections (it can take a moment
    # right after a fresh install/start; slower on WSL / first initdb).
    info "Waiting for PostgreSQL to accept connections..."
    PG_READY=0
    PG_LAST_ERR=""
    for _ in $(seq 1 60); do
        if command -v pg_isready &>/dev/null && ! pg_isready -q 2>/dev/null; then
            PG_LAST_ERR="pg_isready: server not accepting connections yet"
        elif PG_LAST_ERR="$(as_postgres psql -tAc "SELECT 1" 2>&1)" && [[ "$PG_LAST_ERR" == *1* ]]; then
            PG_READY=1
            break
        fi
        sleep 1
    done
    if [[ "$PG_READY" != "1" ]]; then
        warn "Last PostgreSQL check output: ${PG_LAST_ERR}"
        command -v pg_lsclusters &>/dev/null && pg_lsclusters || true
        error "PostgreSQL did not become ready after install (see output above; 'journalctl -u postgresql@*' for details)."
    fi
    info "PostgreSQL is accepting connections."

    install -d -m 0750 -o root -g root /etc/sagedral
    if [[ -f "$PG_SECRET_FILE" ]]; then
        info "Reusing existing PostgreSQL password from ${PG_SECRET_FILE}."
        PG_PASSWORD="$(cat "$PG_SECRET_FILE")"
    else
        # No `tr </dev/urandom | head`: under pipefail tr dies with SIGPIPE
        # (exit 141) and set -e silently aborted the installer here.
        PG_PASSWORD="$(od -An -N64 -tx1 /dev/urandom | tr -d ' \n' | cut -c1-32)"
        [[ ${#PG_PASSWORD} -eq 32 ]] || error "Could not generate a PostgreSQL password."
        # umask only for this write (subshell). A global `umask 077` here made
        # every later file root-only (venv 0700) -> the service could not even
        # execute its python on a FIRST install.
        ( umask 077; echo -n "$PG_PASSWORD" > "$PG_SECRET_FILE" )
        chmod 0600 "$PG_SECRET_FILE"
        chown root:root "$PG_SECRET_FILE"
        info "Generated PostgreSQL password, stored at ${PG_SECRET_FILE} (0600, root-only)."
    fi

    ROLE_EXISTS="$(as_postgres psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='${PG_ROLE_NAME}'" || true)"
    if [[ "$ROLE_EXISTS" != "1" ]]; then
        info "Creating PostgreSQL role '${PG_ROLE_NAME}'..."
        as_postgres psql -q -c "CREATE ROLE ${PG_ROLE_NAME} LOGIN PASSWORD '${PG_PASSWORD}';"
    else
        info "PostgreSQL role '${PG_ROLE_NAME}' already exists; syncing password from secret file."
        as_postgres psql -q -c "ALTER ROLE ${PG_ROLE_NAME} PASSWORD '${PG_PASSWORD}';"
    fi

    DB_EXISTS="$(as_postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='${PG_DB_NAME}'" || true)"
    if [[ "$DB_EXISTS" != "1" ]]; then
        info "Creating PostgreSQL database '${PG_DB_NAME}'..."
        as_postgres createdb -O "${PG_ROLE_NAME}" "${PG_DB_NAME}"
    else
        info "PostgreSQL database '${PG_DB_NAME}' already exists; reusing."
    fi

    info "PostgreSQL is native (apt), listening on localhost only (default listen_addresses)."
    warn "pg_hba.conf: ensure local/127.0.0.1 connections for '${PG_ROLE_NAME}' use scram-sha-256 or md5"
    warn "(default Debian/Ubuntu PostgreSQL ships with 'peer'/'md5' for local connections, which works"
    warn "out of the box for a password-authenticated TCP connection to 127.0.0.1)."
fi

INSTALL_ROOT=/opt/sagedral-ml
VENV_DIR=/opt/sagedral-ml/venv
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
install -d -m 0755 "${INSTALL_ROOT}"

# 3c. Pick an interpreter the pinned requirements support (3.9 - 3.13).
# Newer distros ship Python 3.14+ (Ubuntu 26.04), for which pydantic<2.11,
# pandas<2.3, scikit-learn<1.6 have no wheels -> pip tries to compile them
# (needs Rust) and the install fails. In that case a private CPython 3.12 is
# provisioned with uv under ${INSTALL_ROOT}; the system Python is untouched.
SUPPORTED_PY_MIN=9
SUPPORTED_PY_MAX=13
py_supported() {
    "$1" -c "import sys; sys.exit(0 if sys.version_info[0] == 3 and ${SUPPORTED_PY_MIN} <= sys.version_info[1] <= ${SUPPORTED_PY_MAX} else 1)" 2>/dev/null
}
BASE_PYTHON=""
for candidate in python3.12 python3.11 python3.13 python3.10 python3.9 python3; do
    if command -v "$candidate" &>/dev/null && py_supported "$(command -v "$candidate")"; then
        BASE_PYTHON="$(command -v "$candidate")"
        break
    fi
done
if [[ -z "$BASE_PYTHON" ]]; then
    warn "No system Python 3.${SUPPORTED_PY_MIN}-3.${SUPPORTED_PY_MAX} found (python3 is ${PY_VER}); provisioning a private CPython 3.12 with uv..."
    UV_BIN="${INSTALL_ROOT}/tools/uv"
    if [[ ! -x "$UV_BIN" ]]; then
        install -d -m 0755 "${INSTALL_ROOT}/tools"
        curl -LsSf https://astral.sh/uv/install.sh \
            | env UV_INSTALL_DIR="${INSTALL_ROOT}/tools" UV_NO_MODIFY_PATH=1 sh \
            || error "Could not download uv (needs internet access to astral.sh / github.com)."
    fi
    export UV_PYTHON_INSTALL_DIR="${INSTALL_ROOT}/python"
    "$UV_BIN" python install 3.12 || error "uv could not install CPython 3.12."
    BASE_PYTHON="$("$UV_BIN" python find 3.12)" || error "uv installed CPython 3.12 but it cannot be located."
fi
info "Using Python interpreter for the venv: ${BASE_PYTHON} ($("$BASE_PYTHON" -V 2>&1))"

# Recreate the venv when it was built with a different/unsupported interpreter
# (e.g. a previous failed run on Python 3.14).
if [[ -x "${VENV_DIR}/bin/python" ]]; then
    OLD_VER="$("${VENV_DIR}/bin/python" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || echo none)"
    NEW_VER="$("$BASE_PYTHON" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
    if [[ "$OLD_VER" != "$NEW_VER" ]]; then
        warn "Existing venv uses Python ${OLD_VER}; recreating it with ${NEW_VER}."
        rm -rf "${VENV_DIR}"
    fi
fi
"$BASE_PYTHON" -m venv "${VENV_DIR}"
VENV_PYTHON="${VENV_DIR}/bin/python"
# Repair installs made by older installer versions (venv/python left 0700).
chmod -R go+rX,go-w "${VENV_DIR}"
[[ -d "${INSTALL_ROOT}/python" ]] && chmod -R go+rX,go-w "${INSTALL_ROOT}/python"

# 4. Upgrade pip/setuptools/wheel terlebih dahulu (kritis untuk build Py3.8 wheels)
info "Upgrading pip, setuptools, and wheel for build compatibility..."
"${VENV_PYTHON}" -m pip install --upgrade pip setuptools wheel

# 5. Install Python dependencies from requirements.txt
info "Installing Python dependencies from requirements.txt..."
"${VENV_PYTHON}" -m pip install -r "${PROJECT_DIR}/requirements.txt"

# 5b. Code location the service can import. The unit runs as 'sagedral' with
# ProtectHome=true, so an editable install pointing into /home or /root fails
# with "No module named 'sagedral_ml'" (F-001). Sync such repos to
# ${INSTALL_ROOT}/src; update.sh re-syncs after every git pull.
SOURCE_DIR="${PROJECT_DIR}"
if [[ "${PROJECT_DIR}" == /home/* || "${PROJECT_DIR}" == /root/* ]]; then
    SOURCE_DIR="${INSTALL_ROOT}/src"
    info "Repo is under ${PROJECT_DIR%/*}; syncing code to ${SOURCE_DIR} so the service user can read it..."
    bash "${PROJECT_DIR}/scripts/sync_source.sh" "${PROJECT_DIR}" "${SOURCE_DIR}"
fi

# 6. Install sagedral-ml Python package in editable mode
info "Installing sagedral-ml Python package (editable mode for continuous sync)..."
if [[ "$DB_BACKEND" == "postgresql" ]]; then
    # asyncpg (async runtime) + psycopg2-binary (sync driver, used by Alembic).
    # Without this step the service AND migrations fail against PostgreSQL —
    # see peskiza.md sec17.E step 2b.
    "${VENV_PYTHON}" -m pip install -e "${SOURCE_DIR}[postgres]"
else
    "${VENV_PYTHON}" -m pip install -e "${SOURCE_DIR}"
fi

# 7. Verify sagedral-ml CLI accessible
SAG_CLI=/usr/local/bin/sagedral-ml
[[ ! -d "${SAG_CLI}" ]] || error "CLI destination is a directory: ${SAG_CLI}. Move it aside and re-run."
ln -sfnT "${VENV_DIR}/bin/sagedral-ml" "${SAG_CLI}"
[[ -x "${SAG_CLI}" ]] || error "Installed CLI is not executable."

# 8. Create directories
info "Creating directories..."
if ! id -u sagedral &>/dev/null; then
    useradd --system --home-dir /var/lib/sagedral-ml --shell /usr/sbin/nologin sagedral
fi
install -d -m 2770 -o root -g sagedral /etc/sagedral
chmod 2770 /etc/sagedral
install -d -m 0770 -o sagedral -g sagedral /var/lib/sagedral-ml
install -d -m 0770 -o sagedral -g sagedral /var/lib/sagedral-ml/models
install -d -m 0770 -o sagedral -g sagedral /var/lib/sagedral-ml/backups
install -d -m 0770 -o sagedral -g sagedral /var/lib/sagedral-ml/custom-rules
chown -R sagedral:sagedral /var/lib/sagedral-ml
touch /var/log/sagedral-ml.log
chown sagedral:sagedral /var/log/sagedral-ml.log
chmod 0660 /var/log/sagedral-ml.log

# 9. Config template
FRESH_CONFIG=0
if [[ ! -f /etc/sagedral/config.toml ]]; then
    "${SAG_CLI}" config template > /etc/sagedral/config.toml
    chown root:sagedral /etc/sagedral/config.toml
    chmod 0640 /etc/sagedral/config.toml
    FRESH_CONFIG=1
    info "Created default config at /etc/sagedral/config.toml"
else
    chown root:sagedral /etc/sagedral/config.toml
    chmod 0640 /etc/sagedral/config.toml
fi

# 9b. Modular network config (portable to any network). Values come from flags;
# on a fresh interactive install we also offer to pick the capture interface.
configure_network() {
    local assigns=()
    if [[ -z "$CAP_INTERFACE" && "$FRESH_CONFIG" == "1" && -t 0 ]]; then
        info "Network interfaces detected on this host:"
        ip -o -4 addr show scope global 2>/dev/null | awk '{printf "   %-14s %s\n", $2, $4}' || true
        read -r -p "Capture interface [blank = auto-detect at runtime]: " CAP_INTERFACE || CAP_INTERFACE=""
        if [[ -z "$IGNORED" ]]; then
            read -r -p "Infrastructure IPs to never alert on (gateways/router, comma-separated) [blank]: " IGNORED || IGNORED=""
        fi
    fi
    [[ -n "$CAP_INTERFACE" ]] && assigns+=("capture.interface=${CAP_INTERFACE}")
    [[ -n "$WHITELIST" ]]     && assigns+=("ips.whitelist=${WHITELIST}")
    [[ -n "$IGNORED" ]]       && assigns+=("ips.ignored_addresses=${IGNORED}")
    [[ -n "$ALERT_TH" ]]      && assigns+=("decision.alert_threshold=${ALERT_TH}")
    [[ -n "$BLOCK_TH" ]]      && assigns+=("decision.block_threshold=${BLOCK_TH}")
    if [[ ${#assigns[@]} -gt 0 ]]; then
        info "Applying network config: ${assigns[*]}"
        if "${SAG_CLI}" config set "${assigns[@]}"; then
            chown root:sagedral /etc/sagedral/config.toml
            chmod 0640 /etc/sagedral/config.toml
        else
            warn "config set failed; edit /etc/sagedral/config.toml by hand."
        fi
    else
        info "No network config flags given; capture.interface auto-detects at runtime."
    fi
}
configure_network

if [[ "$DB_BACKEND" == "postgresql" ]]; then
    info "Pointing /etc/sagedral/config.toml at the native PostgreSQL database..."
    PG_PASSWORD="$(cat "$PG_SECRET_FILE")"
    PG_CONN_STRING="postgresql+asyncpg://${PG_ROLE_NAME}:${PG_PASSWORD}@127.0.0.1:5432/${PG_DB_NAME}"
    # Idempotent: rewrite the [database] section's backend/connection_string
    # keys in place, leaving the rest of the file (including any manual
    # edits elsewhere) untouched. Re-running install.sh keeps the same
    # values since they're read back from PG_SECRET_FILE above.
    python3 - "$PG_CONN_STRING" <<'PYEOF'
import re
import sys

conn_string = sys.argv[1]
path = "/etc/sagedral/config.toml"
with open(path, "r", encoding="utf-8") as fh:
    text = fh.read()

if "[database]" not in text:
    text += (
        "\n[database]\n"
        'backend = "postgresql"\n'
        'connection_string = "%s"\n' % conn_string
    )
else:
    section_re = re.compile(r"(\[database\][^\[]*)", re.MULTILINE)

    def rewrite(match: "re.Match[str]") -> str:
        section = match.group(1)
        if re.search(r"^backend\s*=", section, re.MULTILINE):
            section = re.sub(
                r'^backend\s*=.*$', 'backend = "postgresql"', section, flags=re.MULTILINE
            )
        else:
            section = section.rstrip("\n") + '\nbackend = "postgresql"\n'
        if re.search(r"^connection_string\s*=", section, re.MULTILINE):
            section = re.sub(
                r'^connection_string\s*=.*$',
                'connection_string = "%s"' % conn_string,
                section,
                flags=re.MULTILINE,
            )
        else:
            section = section.rstrip("\n") + '\nconnection_string = "%s"\n' % conn_string
        return section

    text = section_re.sub(rewrite, text, count=1)

with open(path, "w", encoding="utf-8") as fh:
    fh.write(text)
PYEOF
    chown root:sagedral /etc/sagedral/config.toml
    chmod 0640 /etc/sagedral/config.toml
    info "config.toml [database] now points to PostgreSQL (password stays in ${PG_SECRET_FILE}, not in git)."
fi

# 10. Enable Kernel IPv4 Forwarding
info "Configuring IPv4 Forwarding for Gateway Inline Mode..."
echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-sagedral.conf
sysctl -p /etc/sysctl.d/99-sagedral.conf 2>/dev/null || sysctl -w net.ipv4.ip_forward=1 2>/dev/null || true

# 11. Initialize nftables table (input, forward, output)
info "Initializing nftables sagedral table (input + forward inline protection)..."
nft add table inet sagedral 2>/dev/null || true
nft add set inet sagedral blocklist "{ type ipv4_addr; }" 2>/dev/null || true
nft add set inet sagedral blocknets "{ type ipv4_addr; flags interval; }" 2>/dev/null || true
nft add chain inet sagedral input "{ type filter hook input priority 0; }" 2>/dev/null || true
nft add rule inet sagedral input ip saddr @blocklist drop 2>/dev/null || true
nft add rule inet sagedral input ip saddr @blocknets drop 2>/dev/null || true
nft add chain inet sagedral forward "{ type filter hook forward priority 0; }" 2>/dev/null || true
nft add rule inet sagedral forward ip saddr @blocklist drop 2>/dev/null || true
nft add rule inet sagedral forward ip saddr @blocknets drop 2>/dev/null || true

# 11b. Run database migrations (alembic head) — needs the DB reachable.
info "Running database migrations (alembic head)..."
if ! "${SAG_CLI}" database migrate 2>&1; then
    error "Database migration failed. Check [database] settings in /etc/sagedral/config.toml and that PostgreSQL is reachable (sudo -u postgres psql -l)."
fi

# 12. ML Model initialization
info "Initializing ML detection models (training production LightGBM pipeline)..."
"${SAG_CLI}" model init --force 2>&1 || true
chown -R sagedral:sagedral /var/lib/sagedral-ml

# 13. Install systemd service + logrotate
info "Installing systemd service..."
cp "${PROJECT_DIR}/systemd/sagedral-ml.service" /etc/systemd/system/sagedral-ml.service
if [[ "$DB_BACKEND" == "postgresql" ]]; then
    # Ensure the service only starts after PostgreSQL is up, and retries
    # briefly if PostgreSQL is still finishing startup (e.g. right after a
    # reboot where both units are enabled). See peskiza.md sec17.E step 7.
    if ! grep -q "^After=.*postgresql" /etc/systemd/system/sagedral-ml.service; then
        sed -i '/^\[Unit\]/a After=postgresql.service\nWants=postgresql.service' \
            /etc/systemd/system/sagedral-ml.service
    fi
fi

info "Installing logrotate configuration..."
if [[ -f "${PROJECT_DIR}/scripts/logrotate.conf" ]]; then
    cp "${PROJECT_DIR}/scripts/logrotate.conf" /etc/logrotate.d/sagedral-ml
    info "Logrotate config installed at /etc/logrotate.d/sagedral-ml"
fi

# systemd is PID 1 also when is-system-running reports "degraded" (common on
# WSL), so only test for the runtime directory.
if [ -d /run/systemd/system ]; then
    SERVICE_USER="$(sed -n 's/^User=//p' /etc/systemd/system/sagedral-ml.service | head -n1)"
    SERVICE_USER="${SERVICE_USER:-root}"
    if ! (cd / && runuser -u "${SERVICE_USER}" -- "${VENV_PYTHON}" -c "import sagedral_ml") ; then
        error "Service user '${SERVICE_USER}' cannot import sagedral_ml from ${SOURCE_DIR} (permissions)."
    fi
    systemctl daemon-reload
    systemctl enable sagedral-ml
    info "Starting SAGEDRAL-ML service via systemd..."
    systemctl restart sagedral-ml || true
    API_PORT="$(sed -n '/^\[api\]/,/^\[/{s/^[[:space:]]*port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p}' /etc/sagedral/config.toml | head -n1)"
    API_PORT="${API_PORT:-8000}"
    info "Waiting for http://127.0.0.1:${API_PORT}/healthz ..."
    HEALTHY=0
    for _ in $(seq 1 60); do
        if curl -fsS -m 3 "http://127.0.0.1:${API_PORT}/healthz" >/dev/null 2>&1; then
            HEALTHY=1
            break
        fi
        sleep 2
    done
    if [[ "$HEALTHY" == "1" ]]; then
        info "SAGEDRAL-ML service is ACTIVE and /healthz answers on port ${API_PORT}. ✅"
    else
        journalctl -u sagedral-ml -n 40 --no-pager || true
        error "Service did not become healthy within 120s (see journal above)."
    fi
else
    warn "System is not booted with systemd as PID 1 (WSL or container environment detected)."
    info "To start SAGEDRAL-ML manually, run: sudo sagedral-ml start"
fi

# 13b. Install & enable the observer service (full-stack health logger).
# Snapshot ditulis ke dalam repo (testing-reports/observer/) -> commit & push.
info "Installing sagedral-observer service..."
if bash "${PROJECT_DIR}/scripts/install_observer.sh" "${PROJECT_DIR}"; then
    info "Observer service installed. Snapshot: ${PROJECT_DIR}/testing-reports/observer/latest.md"
else
    warn "Observer service install reported an issue (non-fatal)."
fi

# 13c. Post-install status check
echo ""
info "Post-install status check..."
sleep 2
if command -v sagedral-ml &>/dev/null; then
    echo ""
    echo "=== ML Model Status (offline check) ==="
    "${SAG_CLI}" model info 2>&1 || true
    echo ""
fi

echo ""
echo -e "${GREEN}================================================${NC}"
echo -e "${GREEN}  SAGEDRAL-ML installation completed!${NC}"
echo -e "${GREEN}================================================${NC}"
echo "Python (venv)    : $("${VENV_PYTHON}" -V 2>&1) ✅"
echo "Code location    : ${SOURCE_DIR}"
echo "Database backend : ${DB_BACKEND}"
if [[ "$DB_BACKEND" == "postgresql" ]]; then
    echo "PostgreSQL       : role='${PG_ROLE_NAME}' db='${PG_DB_NAME}' host=127.0.0.1:5432 (password: ${PG_SECRET_FILE})"
fi
echo ""
echo "Start service : systemctl start sagedral-ml"
echo "                (or non-systemd: sudo sagedral-ml start)"
echo "Check status  : sagedral-ml status          -> ML Model Loaded should now be True"
echo "Model details : sagedral-ml model info"
echo "Re-init model : sagedral-ml model init --force"
echo "Web Dashboard : http://localhost:8000"
echo ""
echo -e "${YELLOW}👉 NEXT STEPS (portable to any network):${NC}"
echo "   1. Network config (if not already passed as flags):"
echo "      sagedral-ml config set capture.interface=<iface> ips.ignored_addresses=<gw,router>"
echo "      (capture.interface auto-detects at runtime when left blank)"
echo "   2. Train a model on this network, then enable adaptive training so it"
echo "      keeps learning this network's own traffic:"
echo "      sagedral-ml model train ... (see docs/RUNBOOK.md)  ·  campaign + retrain"
echo "   3. Restart: systemctl restart sagedral-ml"

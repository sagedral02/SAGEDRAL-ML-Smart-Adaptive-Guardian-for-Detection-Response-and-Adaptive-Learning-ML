#!/bin/bash
# Copy the working tree of the git checkout to a location the service user can
# read (default /opt/sagedral-ml/src). Used by install.sh and update.sh when the
# repo lives under /home or /root: the systemd unit runs as 'sagedral' with
# ProtectHome=true, so an editable install pointing into /home cannot be
# imported (peskiza.md F-001: "No module named 'sagedral_ml'").
#
# usage: sudo bash scripts/sync_source.sh <project_dir> <dest_dir>
set -euo pipefail
SRC="${1:?project dir}"
DST="${2:?destination dir}"
[[ -f "${SRC}/pyproject.toml" ]] || { echo "[ERROR] ${SRC} is not the SAGEDRAL-ML repo" >&2; exit 1; }
case "${DST}" in
    /opt/sagedral-ml/*) ;;
    *) echo "[ERROR] refusing to sync into ${DST} (must be under /opt/sagedral-ml)" >&2; exit 1 ;;
esac

install -d -m 0755 "${DST}"
rsync -a --delete \
    --exclude '.git/' --exclude 'venv/' --exclude '.venv/' --exclude 'node_modules/' \
    --exclude '.devdata/' --exclude '__pycache__/' --exclude '*.pyc' --exclude '.pytest_cache/' \
    --exclude 'testing-reports/' --exclude '.coverage' --exclude '*.log' \
    "${SRC}/" "${DST}/"
# root-owned, world-readable, not writable by the service user
chown -R root:root "${DST}"
chmod -R u+rwX,go+rX,go-w "${DST}"
echo "${SRC}" > "${DST}/.synced_from"
echo "[INFO] Synced code ${SRC} -> ${DST}"

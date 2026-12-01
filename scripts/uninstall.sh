#!/bin/bash
# SAGEDRAL-ML Uninstaller Script
set -euo pipefail

CONFIG_FILE="/etc/sagedral/config.toml"
DB_BACKEND="sqlite"
if [[ -f "$CONFIG_FILE" ]]; then
    # Best-effort TOML read: look for backend = "postgresql" under [database].
    backend_line="$(awk '/^\[database\]/{f=1} f&&/^backend/{print; exit} /^\[/&&!/^\[database\]/{if(f)exit}' "$CONFIG_FILE" 2>/dev/null || true)"
    if echo "$backend_line" | grep -qi 'postgresql'; then
        DB_BACKEND="postgresql"
    fi
fi

echo "Stopping systemd service..."
systemctl stop sagedral-ml 2>/dev/null || true
systemctl disable sagedral-ml 2>/dev/null || true

rm -f /etc/systemd/system/sagedral-ml.service
systemctl daemon-reload 2>/dev/null || true

echo "Removing nftables table..."
nft delete table inet sagedral 2>/dev/null || true

echo "Uninstalling Python package..."
if [[ -L /usr/local/bin/sagedral-ml ]] && \
   [[ "$(readlink /usr/local/bin/sagedral-ml)" == "/opt/sagedral-ml/venv/bin/sagedral-ml" ]]; then
    rm -f /usr/local/bin/sagedral-ml
fi
rm -rf /opt/sagedral-ml/venv
# Installer artifacts (no user data): synced code copy, uv-provisioned CPython, uv binary.
rm -rf /opt/sagedral-ml/src /opt/sagedral-ml/python /opt/sagedral-ml/tools
rmdir /opt/sagedral-ml 2>/dev/null || true

echo "Cleaning up ML model files (remove /var/lib/sagedral-ml/models)..."
if [[ -d /var/lib/sagedral-ml/models ]]; then
    rm -f /var/lib/sagedral-ml/models/anomaly_detector.pkl
    rm -f /var/lib/sagedral-ml/models/attack_classifier.pkl
    rm -f /var/lib/sagedral-ml/models/feature_names.json
fi

echo "SAGEDRAL-ML uninstalled successfully."
echo ""
if [[ "$DB_BACKEND" == "postgresql" ]]; then
    echo "Note: config detected database.backend = \"postgresql\". This script does NOT touch"
    echo "      the PostgreSQL role/database (data is PRESERVED by design — uninstalling the"
    echo "      service must never silently drop a production database)."
    echo "      Config (/etc/sagedral/config.toml) and logs (/var/log/sagedral-ml.log) are also PRESERVED."
    echo "      To remove them, back up first (sagedral-ml backup create), then:"
    echo "        sudo -u postgres dropdb sagedral      # drops the PostgreSQL database"
    echo "        sudo -u postgres psql -c \"DROP ROLE sagedral;\"   # drops the role"
    echo "        sudo rm -rf /etc/sagedral /var/log/sagedral-ml.log"
    echo "      (PostgreSQL itself, installed via apt, is left in place; remove with your"
    echo "       distro's package manager if it's not used by anything else.)"
else
    echo "Note: Database (/var/lib/sagedral-ml/sagedral.db), config (/etc/sagedral/config.toml), and"
    echo "      logs (/var/log/sagedral-ml.log) have been PRESERVED. Delete them manually if desired:"
    echo "        sudo rm -rf /var/lib/sagedral-ml /etc/sagedral /var/log/sagedral-ml.log"
fi

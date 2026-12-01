#!/usr/bin/env bash
# Linux/VM background runner for the SAGEDRAL-ML autotest.
#   bash scripts/autotest/run_autotest.sh once            # single run, push report
#   bash scripts/autotest/run_autotest.sh start           # background daemon (watch origin, auto-pull, test, push)
#   bash scripts/autotest/run_autotest.sh stop|status|log
#   bash scripts/autotest/run_autotest.sh install-service # systemd service (needs sudo)
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO"
PY="$REPO/venv/bin/python"; [[ -x "$PY" ]] || PY="$(command -v python3)"
PIDFILE="$REPO/testing-reports/.autotest.pid"
LOG="$REPO/testing-reports/daemon.out"
INTERVAL="${AUTOTEST_INTERVAL:-120}"
# AUTOTEST_PUSH=0 -> test + write testing-reports/ locally, never push.
PUSH_FLAG="--push"; [[ "${AUTOTEST_PUSH:-1}" == "0" ]] && PUSH_FLAG=""
ARGS=(--watch "$INTERVAL" --auto-pull ${PUSH_FLAG} ${AUTOTEST_EXTRA:-})
mkdir -p testing-reports

case "${1:-once}" in
  once)   exec "$PY" scripts/autotest/autotest.py ${PUSH_FLAG} ${AUTOTEST_EXTRA:-} ;;
  start)
    if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then echo "already running (pid $(cat "$PIDFILE"))"; exit 0; fi
    nohup "$PY" scripts/autotest/autotest.py "${ARGS[@]}" >>"$LOG" 2>&1 &
    echo $! >"$PIDFILE"; echo "started pid $! (log: $LOG)" ;;
  stop)   [[ -f "$PIDFILE" ]] && kill "$(cat "$PIDFILE")" 2>/dev/null && rm -f "$PIDFILE" && echo stopped || echo "not running" ;;
  status) [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null && echo "running pid $(cat "$PIDFILE")" || echo "not running"
          head -3 testing-reports/GAPS.log 2>/dev/null || true ;;
  log)    tail -n 50 -f "$LOG" ;;
  install-service)
    [[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
    OWNER="$(stat -c %U "$REPO")"
    cat >/etc/systemd/system/sagedral-autotest.service <<EOF
[Unit]
Description=SAGEDRAL-ML autonomous test runner (writes testing-reports/ and pushes)
After=network-online.target

[Service]
Type=simple
User=$OWNER
WorkingDirectory=$REPO
ExecStart=$PY $REPO/scripts/autotest/autotest.py ${ARGS[*]}
Restart=always
RestartSec=30
Nice=10

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload && systemctl enable --now sagedral-autotest && echo "installed: journalctl -u sagedral-autotest -f" ;;
  *) echo "usage: $0 once|start|stop|status|log|install-service"; exit 2 ;;
esac

#!/usr/bin/env bash
# Stream Goodix driver logs during enroll (fp_dbg goes to fprintd, not fprintd-enroll).
set -euo pipefail

CONF_DIR="/etc/systemd/system/fprintd.service.d"
CONF="${CONF_DIR}/goodix-debug.conf"

case "${1:-on}" in
  on)
    sudo mkdir -p "${CONF_DIR}"
    printf '%s\n' '[Service]' 'Environment=G_MESSAGES_DEBUG=libfprint' | sudo tee "${CONF}" >/dev/null
    sudo systemctl daemon-reload
    echo "Enabled. Restart fprintd, then enroll, then:"
    echo "  journalctl -u fprintd -f"
    sudo systemctl restart fprintd
    ;;
  off)
    sudo rm -f "${CONF}"
    sudo systemctl daemon-reload
    sudo systemctl restart fprintd
    echo "Goodix debug logging disabled."
    ;;
  *)
    echo "Usage: $0 [on|off]" >&2
    exit 1
    ;;
esac
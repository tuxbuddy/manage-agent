#!/bin/bash
# OCM Agent uninstall script
set -e

INSTALL_DIR="/opt/ocm-agent"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script must be run as root (sudo bash uninstall.sh)" >&2
    exit 1
fi

echo "Uninstalling OCM Agent..."

systemctl stop ocm-agent 2>/dev/null || true
systemctl disable ocm-agent 2>/dev/null || true
rm -f /etc/systemd/system/ocm-agent.service
systemctl daemon-reload 2>/dev/null || true

# Remove chattr protection before deleting.
chattr -i "$INSTALL_DIR" 2>/dev/null || true
rm -rf "$INSTALL_DIR"

echo "OCM Agent uninstalled."

#!/bin/bash
# Manage Agent uninstall script
set -e

INSTALL_DIR="/opt/manage-agent"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script must be run as root (sudo bash uninstall.sh)" >&2
    exit 1
fi

echo "Uninstalling Manage Agent..."

systemctl stop manage-agent 2>/dev/null || true
systemctl disable manage-agent 2>/dev/null || true
rm -f /etc/systemd/system/manage-agent.service
systemctl daemon-reload 2>/dev/null || true

# Remove chattr protection before deleting.
chattr -i "$INSTALL_DIR" 2>/dev/null || true
rm -rf "$INSTALL_DIR"

echo "Manage Agent uninstalled."

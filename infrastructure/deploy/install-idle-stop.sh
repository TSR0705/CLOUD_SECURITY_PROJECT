#!/usr/bin/env bash
# Installs the idle auto-stop timer (Azure only). Usage: sudo ./install-idle-stop.sh
set -euo pipefail
cd "$(dirname "$0")"
command -v jq >/dev/null || { apt-get update -qq && apt-get install -y -qq jq >/dev/null; }
install -m 0755 idle-stop.sh /usr/local/sbin/sug-idle-stop
cat > /etc/systemd/system/sug-idle-stop.service <<'UNIT'
[Unit]
Description=SUG: deallocate the VM when the API has been idle
After=docker.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/sug-idle-stop
UNIT
cat > /etc/systemd/system/sug-idle-stop.timer <<'UNIT'
[Unit]
Description=SUG: check for idleness every 15 minutes
[Timer]
OnBootSec=15min
OnUnitActiveSec=15min
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now sug-idle-stop.timer
systemctl list-timers sug-idle-stop.timer --no-pager | head -3

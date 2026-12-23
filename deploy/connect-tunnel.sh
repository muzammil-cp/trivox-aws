#!/bin/bash
# Dedicated remotely managed tunnel only. Never print the token or pass it via argv.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Use sudo -i first'; exit 1; }
if systemctl cat cloudflared.service >/dev/null 2>&1 || systemctl cat trivox-tunnel.service >/dev/null 2>&1 || pgrep -x cloudflared >/dev/null || [[ -e /etc/trivox/connector.token ]]; then
  echo 'Existing connector or token found. Inspect it before making changes. Nothing overwritten.'
  exit 1
fi
curl -fsS -H 'Host: trivoxgaming-host.indevs.in' http://127.0.0.1:8080/healthz | grep -q '"ok"'
if ! command -v cloudflared >/dev/null; then
  curl -fsSL https://pkg.cloudflare.com/cloudflared.repo -o /etc/yum.repos.d/cloudflared.repo
  dnf --refresh install -y cloudflared
fi
[[ -x /usr/bin/cloudflared ]] || { echo 'Check RPM path for cloudflared.'; exit 1; }
/usr/bin/cloudflared tunnel run --help | grep -- '--token-file' >/dev/null || { echo 'Upgrade cloudflared to support --token-file.'; exit 1; }
umask 077
read -rsp 'Paste only the token of the existing remotely managed tunnel, then Enter: ' token
echo
[[ $token =~ ^[A-Za-z0-9_+/=-]{40,}$ ]] || { echo 'Expected the token alone, not the entire command.'; exit 1; }
printf '%s' "$token" > /etc/trivox/connector.token
unset token
cat >/etc/systemd/system/trivox-tunnel.service <<'EOF'
[Unit]
Description=Cloudflare Tunnel for Trivox
Wants=network-online.target
After=network-online.target trivox.service
[Service]
ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate run --token-file /etc/trivox/connector.token
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/trivox-tunnel.service
systemctl daemon-reload
systemctl enable --now trivox-tunnel
systemctl is-active trivox-tunnel
echo 'Verify connector health in Cloudflare and test the public HTTPS URL from another browser.'

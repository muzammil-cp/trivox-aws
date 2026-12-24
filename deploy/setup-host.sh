#!/bin/bash
# Run as root on the fresh Amazon Linux 2023 host AFTER mounting the data volume.
set -euo pipefail
cd /opt/trivox
if systemctl is-active --quiet trivox; then echo 'Stop and back up the existing panel before upgrading.'; exit 1; fi
findmnt -n -o FSTYPE,OPTIONS /srv/trivox | grep -Eq '^xfs .*p(rj)?quota' || { echo 'Mount XFS data volume with prjquota first'; exit 1; }
dnf install -y docker python3.12 python3.12-pip xfsprogs amazon-cloudwatch-agent logrotate sudo diffutils
id trivox >/dev/null 2>&1 || useradd --system --create-home --shell /sbin/nologin trivox
usermod -aG docker trivox
install -d -o trivox -g trivox -m 700 /srv/trivox/users /srv/trivox/user_servers /var/log/trivox
chown trivox:trivox /srv/trivox
install -d -m 700 /etc/trivox
test -f /etc/trivox/panel.env || install -m 600 deploy/trivox.env.example /etc/trivox/panel.env
python3.12 -m venv /opt/trivox/.venv
/opt/trivox/.venv/bin/pip install -r requirements.txt
install -m 755 deploy/trivox-quota deploy/trivox-firewall deploy/trivox-stop-containers /usr/local/sbin/
printf 'trivox ALL=(root) NOPASSWD: /usr/local/sbin/trivox-quota\n' >/etc/sudoers.d/trivox-quota
chmod 440 /etc/sudoers.d/trivox-quota
visudo -cf /etc/sudoers.d/trivox-quota
install -m 644 deploy/trivox.service deploy/trivox-firewall.service /etc/systemd/system/
systemctl enable --now docker
docker build --pull -f deploy/containers/Dockerfile.python -t trivox-python:capstone deploy/containers
docker build --pull -f deploy/containers/Dockerfile.node -t trivox-node:capstone deploy/containers
/opt/trivox/.venv/bin/python deploy/verify_images.py
systemctl daemon-reload
systemctl enable trivox-firewall
systemctl restart trivox-firewall
cat >/etc/logrotate.d/trivox <<'EOF'
/var/log/trivox/*.log {
    daily
    rotate 7
    size 10M
    compress
    missingok
    notifempty
    copytruncate
}
EOF
echo 'Host prerequisites ready. The first-install helper will configure the panel and agent.'

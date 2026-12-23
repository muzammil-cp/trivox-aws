#!/bin/bash
set -euo pipefail
exec 9>/run/trivox-backup.lock
flock -n 9 || exit 1
source /etc/trivox/backup.env
exec >>/var/log/trivox/backup.log 2>&1
active=0
systemctl is-active --quiet trivox && active=1
tmp=$(mktemp -d /var/tmp/trivox-backup.XXXXXX)
finish() {
  status=$?
  trap - EXIT
  if ((active)); then
    systemctl start trivox || status=1
    if ! curl --retry 10 --retry-delay 2 --retry-connrefused --max-time 5 -fsS \
        -H 'Host: trivoxgaming-host.indevs.in' http://127.0.0.1:8080/healthz | grep -q '"ok"'; then
      status=1
    fi
  fi
  value=1; if ((status)); then value=0; fi
  aws cloudwatch put-metric-data --region "$AWS_REGION" --namespace Trivox \
    --metric-name BackupSuccess --value "$value" --unit Count --dimensions "Project=$PROJECT" || status=1
  echo "$(date -u +%FT%TZ) backup_exit=$status"
  # This directory was just created by mktemp with a fixed prefix.
  rm -f -- "$tmp/backup.tar.gz"
  rmdir -- "$tmp"
  exit "$status"
}
trap finish EXIT
systemctl stop trivox
remaining=$(docker ps -q --filter label=trivox.managed=true)
if [[ -n "$remaining" ]]; then
  echo 'Tenant containers still running; refusing inconsistent backup'; exit 1
fi
/opt/trivox/.venv/bin/python /opt/trivox/tools/backup.py create /srv/trivox "$tmp/backup.tar.gz"
aws s3 cp "$tmp/backup.tar.gz" "s3://$BACKUP_BUCKET/backups/$(date -u +%Y%m%dT%H%M%SZ).tar.gz" --region "$AWS_REGION" --sse AES256

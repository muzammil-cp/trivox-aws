#!/bin/bash
# Run on EC2 as root after connecting the tunnel. This does not print secrets.
set -euo pipefail
for unit in docker trivox-firewall trivox amazon-cloudwatch-agent trivox-tunnel; do
  echo "$unit"
  systemctl is-active "$unit"
done
findmnt -n -o FSTYPE,OPTIONS --mountpoint /srv/trivox | grep -E '^xfs .*p(rj)?quota'
iptables -C DOCKER-USER -i trivox0 -j TRIVOX-EGRESS
iptables -C INPUT -i trivox0 -m conntrack --ctstate NEW -j REJECT
iptables -S TRIVOX-EGRESS
docker network inspect --format '{{json .Options}}' trivox-tenants
/opt/trivox/.venv/bin/python /opt/trivox/deploy/verify_images.py --running
docker run --rm --network trivox-tenants --read-only --user 65534:65534 \
  --cap-drop ALL --entrypoint python trivox-python:capstone -c '
import socket, urllib.request
for host in ("pypi.org", "files.pythonhosted.org"):
    socket.getaddrinfo(host, 443, socket.AF_INET)
    print(host, "DNS OK", flush=True)
with urllib.request.urlopen("https://pypi.org/simple/flask/", timeout=10) as response:
    print("Flask index HTTPS", response.status)'
curl --max-time 10 -fsS -H 'Host: trivoxgaming-host.indevs.in' http://127.0.0.1:8080/healthz | grep '"ok"'
curl --max-time 15 -fsS https://trivoxgaming-host.indevs.in/healthz | grep '"ok"'
# Check the deployed dashboard against the release and the JavaScript served by Gunicorn.
(
  cd /opt/trivox
  sha256sum --check --quiet RELEASE.sha256
  curl --max-time 10 -fsS -H 'Host: trivoxgaming-host.indevs.in' http://127.0.0.1:8080/static/js/app.js | cmp - static/js/app.js
  grep -q 'openCreateDialog' templates/dashboard.html
  grep -q 'openMoveDialog' templates/dashboard.html
  echo 'Dashboard release and served JavaScript verified.'
)
sudo -u trivox env TRIVOX_DATA_DIR=/srv/trivox /opt/trivox/.venv/bin/python - <<'PY'
import sqlite3
from pathlib import Path
from contextlib import closing
with closing(sqlite3.connect('file:/srv/trivox/database.db?mode=ro',uri=True)) as db:
    assert db.execute('pragma quick_check').fetchone()[0]=='ok'
    seen=set()
    for sid,path,port in db.execute('SELECT id,server_dir,port FROM servers ORDER BY id'):
        assert port and 1024<=port<=65535 and port!=8080 and port not in seen
        assert Path(path).is_dir()
        seen.add(port)
        print(f'Server #{sid}  https://trivoxgaming-host.indevs.in/web/{port}/')
PY
docker ps --filter label=trivox.managed=true --format '{{.Names}} {{.Ports}}'
for cid in $(docker ps -q --filter label=trivox.managed=true); do
  docker inspect "$cid" | python3 -c '
import sys,json
c=json.load(sys.stdin)[0]
h=c["HostConfig"]
assert h["NetworkMode"]=="trivox-tenants"
assert h["ReadonlyRootfs"] and "ALL" in h["CapDrop"]
assert h["Memory"]>0 and h["NanoCpus"]>0 and h["PidsLimit"]>0
assert c["Config"]["User"].split(":")[0] not in ("","root","0")
bindings=list((h["PortBindings"] or {}).values())
assert bindings and all(entries and all(e["HostIp"]=="127.0.0.1" for e in entries) for entries in bindings)
assert not any(m["Destination"]=="/var/run/docker.sock" for m in c["Mounts"])
print(c["Name"], "runtime checks passed")'
done
xfs_quota -x -c 'report -p -h' /srv/trivox
echo 'Check running site links independently from another browser. This check does not verify alert delivery.'

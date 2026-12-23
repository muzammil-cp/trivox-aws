"""In-place application release for a provisioned Trivox host. Run via the deployment SSM document."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

APP = Path('/opt/trivox')
VERSIONS = Path('/opt/trivox-releases')
DATA = Path('/srv/trivox')
ETC = Path('/etc/trivox')
HOST = 'trivoxgaming-host.indevs.in'
TAGS = ('trivox-python:capstone', 'trivox-node:capstone')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, **kwargs):
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def output(*args):
    return run(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


def validate_inputs(bucket, sha, repo, python_digest, node_digest):
    require(re.fullmatch(r'[a-z0-9-]{3,63}', bucket), 'Invalid bucket')
    require(re.fullmatch('[a-f0-9]{64}', sha), 'Invalid release hash')
    require(re.fullmatch(r'[0-9]{12}\.dkr\.ecr\.ap-south-1\.amazonaws\.com/[a-z0-9_-]+', repo),
            'Expected the private Mumbai repository')
    for digest in (python_digest, node_digest):
        require(re.fullmatch('sha256:[a-f0-9]{64}', digest), 'Invalid image digest')


def unpack(archive, target, sha):
    """Only materialize files recorded by the release builder. Never follow ZIP paths."""
    require(hashlib.sha256(archive.read_bytes()).hexdigest() == sha, 'Wrong release checksum')
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        require(len(names) == len(set(names)), 'Duplicate ZIP entry')
        manifest = z.read('RELEASE.sha256')
        records = {}
        for line in manifest.decode().splitlines():
            digest, name = line.split('  ', 1)
            path = PurePosixPath(name)
            require(name not in records and path.parts and not path.is_absolute() and '..' not in path.parts
                    and path.as_posix() == name and '\\' not in name and ':' not in name
                    and path.parts[0] not in ('.venv', 'users', 'user_servers', 'database.db', 'RELEASE.sha256'),
                    'Unsafe release path')
            records[name] = digest
        require(set(names) == set(records) | {'RELEASE.sha256'}, 'Unlisted files in release')
        for name, digest in records.items():
            require(not stat.S_ISLNK(z.getinfo(name).external_attr >> 16), 'Link in release')
            raw = z.read(name)
            require(hashlib.sha256(raw).hexdigest() == digest, 'File checksum mismatch')
            dest = target / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open('xb') as f:
                f.write(raw)
        (target / 'RELEASE.sha256').write_bytes(manifest)


def host_guard(bucket):
    config = dict(line.split('=', 1) for line in (ETC / 'backup.env').read_text().splitlines() if '=' in line)
    require(config.get('BACKUP_BUCKET') == bucket and config.get('PROJECT') == 'trivox-capstone',
            'Deployment does not match this installation')
    require(DATA.is_mount() and (DATA / 'database.db').is_file(), 'Missing mounted database')
    require(all((DATA / d).is_dir() for d in ('users', 'user_servers')), 'Workspace storage missing')
    device = output('findmnt', '-n', '-o', 'SOURCE', '--mountpoint', DATA)
    serial = output('lsblk', '-nd', '-o', 'SERIAL', device).replace('-', '')
    require(serial and serial == config.get('DATA_VOLUME', '').replace('-', ''), 'Wrong EBS volume')
    require((ETC / 'panel.env').is_file() and (ETC / 'connector.token').is_file(),
            'Panel and tunnel must already be installed')
    for service in ('docker', 'trivox', 'trivox-tunnel', 'trivox-firewall'):
        run('systemctl', 'is-active', '--quiet', service)


def snapshot():
    # Use the service identity for SQLite WAL files. Never write credentials to the log.
    code = """import sqlite3,json,hashlib
db = sqlite3.connect('file:/srv/trivox/database.db?mode=ro',uri=True)
if db.execute('pragma quick_check').fetchone()[0] != 'ok': raise SystemExit('Database check failed')
users = [(uid,name,hashlib.sha256(str(pw).encode()).hexdigest()) for uid,name,pw in
         db.execute('SELECT id,username,password FROM users')]
sites = list(db.execute('SELECT id,user_id,port,server_dir FROM servers'))
running = list(db.execute('SELECT s.id,s.port FROM servers s JOIN users u ON u.id=s.user_id WHERE s.is_running=1 AND u.is_suspended=0'))
print(json.dumps([users,sites,running]))"""
    return json.loads(output('sudo', '-u', 'trivox', '/usr/bin/python3.12', '-c', code))


def site_check(before):
    import socket
    users, sites, running = before
    deadline = time.monotonic() + 150
    while True:
        try:
            for url in ('http://127.0.0.1:8080/healthz', f'https://{HOST}/healthz'):
                reply = output('curl', '-fsS', '--max-time', '6', '-H', 'Host: ' + HOST, '-H', 'Cache-Control: no-cache', url)
                require(json.loads(reply).get('status') == 'ok', 'Panel health failed')
            login = output('curl', '-fsS', '--max-time', '6', '-H', 'Host: ' + HOST, 'http://127.0.0.1:8080/login')
            require('csrf-token' in login, 'Login page missing')
            live = output('docker', 'ps', '--filter', 'label=trivox.managed=true', '--format', '{{.Names}}').splitlines()
            for sid, port in running:
                require(f'trivox-server-{sid}' in live, f'Waiting for server {sid}')
                with socket.create_connection(('127.0.0.1', port), timeout=2):
                    pass
            break
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(3)
    accounts, assignments, _ = snapshot()
    require(all(user in accounts for user in users) and all(site in assignments for site in sites),
            'Account or workspace check failed')
    run(APP / '.venv/bin/python', APP / 'deploy/verify_images.py', '--running')


def backup(bucket, tmp):
    require(not output('docker', 'ps', '-q', '--filter', 'label=trivox.managed=true'),
            'A tenant container is still running')
    archive = tmp / 'before-release.tar.gz'
    # Run the existing consistent backup under the application identity.
    folder = tmp / 'snapshot'
    folder.mkdir(mode=0o700)
    shutil.chown(folder, user='trivox', group='trivox')
    tmp.chmod(0o711)
    run('sudo', '-u', 'trivox', APP / '.venv/bin/python', APP / 'tools/backup.py',
        'create', DATA, folder / archive.name)
    (folder / archive.name).rename(archive)
    key = 'backups/before-release-' + time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '.tar.gz'
    run('aws', 's3', 'cp', archive, f's3://{bucket}/{key}', '--sse', 'AES256', '--only-show-errors')
    print('Uploaded', key, flush=True)


def switch(path):
    link = VERSIONS / 'pending'
    if link.is_symlink():
        link.unlink()
    link.symlink_to(path, target_is_directory=True)
    os.replace(link, APP)


def activate(candidate, images, bucket, tmp):
    previous = APP.resolve()
    original = not APP.is_symlink()
    old_images = [output('docker', 'image', 'inspect', '--format', '{{.Id}}', tag) for tag in TAGS]
    run('systemctl', 'stop', 'trivox')
    moved = False
    try:
        before = snapshot()
        backup(bucket, tmp)
        if original:
            previous = VERSIONS / ('initial-' + candidate.name)
            APP.rename(previous)
            moved = True
        switch(candidate)
        moved = True
        for image, tag in zip(images, TAGS):
            run('docker', 'tag', image, tag)
        run(APP / '.venv/bin/python', APP / 'deploy/verify_images.py')
        run('systemctl', 'start', 'trivox')
        site_check(before)
    except BaseException:
        print('Release failed. Recovering the previous service.', flush=True)
        if moved:
            run('systemctl', 'stop', 'trivox')
            switch(previous)
            for old, tag in zip(old_images, TAGS):
                run('docker', 'tag', old, tag)
        run('systemctl', 'start', 'trivox')
        if moved:
            site_check(before)
        raise
    print('Release healthy. Previous application retained at', previous)


def deploy(bucket, sha, repo, python_digest, node_digest):
    import fcntl
    validate_inputs(bucket, sha, repo, python_digest, node_digest)
    require(os.geteuid() == 0 and sys.platform == 'linux', 'Run on the EC2 host')
    os.umask(0o022)
    os.environ['AWS_DEFAULT_REGION'] = os.environ['AWS_REGION'] = 'ap-south-1'
    os.chdir('/')
    with open('/run/trivox-backup.lock', 'a') as lock, tempfile.TemporaryDirectory(dir='/var/tmp') as work:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        host_guard(bucket)
        VERSIONS.mkdir(mode=0o755, exist_ok=True)
        tmp = Path(work)
        archive = tmp / 'release.zip'
        run('aws', 's3', 'cp', f's3://{bucket}/backups/releases/{sha}.zip', archive, '--only-show-errors')
        candidate = Path(tempfile.mkdtemp(prefix=sha[:12]+'-', dir=VERSIONS))
        candidate.chmod(0o755)
        unpack(archive, candidate, sha)
        for name in ('trivox.service','trivox-firewall.service','trivox-firewall','trivox-quota',
                     'trivox-stop-containers','trivox.env.example'):
            require((candidate/'deploy'/name).read_bytes() == (APP/'deploy'/name).read_bytes(),
                    f'Host configuration {name} needs separate operator review')
        run('python3.12', '-m', 'venv', candidate / '.venv')
        run(candidate / '.venv/bin/python', '-m', 'pip', 'install', '--disable-pip-version-check',
            '--no-cache-dir', '-r', candidate / 'requirements.txt', timeout=300)
        docker_config = tmp / 'docker'
        docker_config.mkdir(mode=0o700)
        password = subprocess.check_output(['aws', 'ecr', 'get-login-password'])
        run('docker', '--config', docker_config, 'login', '--username', 'AWS',
            '--password-stdin', repo.split('/')[0], input=password)
        images = [repo+'@'+digest for digest in (python_digest, node_digest)]
        identifiers = []
        for image in images:
            run('docker', '--config', docker_config, 'pull', image, timeout=240)
            identifiers.append(output('docker', 'image', 'inspect', '--format', '{{.Id}}', image))
        activate(candidate, identifiers, bucket, tmp)


if __name__ == '__main__':
    deploy(*sys.argv[1:])

"""Linux Docker adapter. Only the trusted panel can reach the Docker socket.

Tenant commands are argument arrays; custom host shell commands are never run.
Host firewall and XFS project quotas are installed by deploy/setup-host.sh.
"""
import json
import math
import os
from pathlib import Path
import subprocess
import sys

from security_support import contained

IMAGES = {'python': 'trivox-python:capstone', 'nodejs': 'trivox-node:capstone',
          'html': 'trivox-python:capstone'}


def name(server_id):
    return 'trivox-server-' + str(int(server_id))


def call(*args, check=True):
    return subprocess.run(['docker', *args], check=check, capture_output=True,
                          text=True, timeout=30)


def limits(conf):
    cpu, memory, disk = [float(conf[k]) for k in ('cpu_limit', 'mem_limit', 'disk_limit')]
    if not all(math.isfinite(n) and n > 0 for n in (cpu, memory, disk)):
        raise ValueError('CPU, memory and disk limits must be positive finite numbers')
    if cpu > 100 or memory < 64 or disk < 16 or disk > 100000 or memory > 65536:
        raise ValueError('Docker mode requires CPU <= 100%, RAM 64-65536 MB and disk 16-100000 MB')
    # Match the existing dashboard: percentage of total host CPU capacity.
    return max(0.01, (os.cpu_count() or 1) * cpu / 100), int(memory), int(disk)


def command(conf, directory, port, uid, gid):
    runtime = conf['runtime_type'] or 'python'
    if runtime not in IMAGES:
        raise ValueError('AWS Docker mode supports Python, Node.js and HTML only')
    entry = conf['startup_file'] or ('index.html' if runtime == 'html' else 'main.py')
    if not contained(directory, Path(directory) / entry) or entry.startswith('-'):
        raise ValueError('Invalid entry file')
    cpus, memory, _ = limits(conf)
    args = ['run', '--name', name(conf['id']), '--label', 'trivox.managed=true',
            '--init', '--restart', 'no', '--user', f'{uid}:{gid}',
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
            '--read-only', '--pids-limit', '128', '--cpus', str(cpus),
            '--memory', f'{memory}m', '--memory-swap', f'{memory}m',
            '--network', 'trivox-tenants', '--sysctl', 'net.ipv6.conf.all.disable_ipv6=1',
            '--publish', f'127.0.0.1:{int(port)}:{int(port)}',
            '--mount', f'type=bind,src={Path(directory).resolve()},dst=/workspace',
            '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=64m',
            '--workdir', '/workspace', '--env', f'PORT={int(port)}',
            '--env', f'SERVER_PORT={int(port)}', '--env', 'HOST=0.0.0.0',
            '--env', 'HOME=/workspace', '--env', 'PYTHONUNBUFFERED=1',
            '--log-opt', 'max-size=5m', '--log-opt', 'max-file=2',
            IMAGES[runtime], runtime, entry, conf['requirements_file'] or '',
            conf['extra_packages'] or '']
    return args


def start(conf, directory, port):
    if sys.platform != 'linux':
        raise RuntimeError('Docker execution mode requires the documented Linux host setup')
    root = os.environ['TRIVOX_DATA_DIR']
    if not any(contained(Path(root) / d, directory) for d in ('users', 'user_servers')):
        raise ValueError('Workspace must be inside the configured data directory')
    prepare_workspace(conf, directory)
    call('network', 'inspect', 'trivox-tenants')
    call('image', 'inspect', IMAGES.get(conf['runtime_type'], 'unsupported'))
    call('rm', '-f', name(conf['id']), check=False)
    args = command(conf, directory, port, os.getuid(), os.getgid())
    process = subprocess.Popen(['docker', *args], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                               text=True, encoding='utf-8', errors='replace', bufsize=1)
    return process


def prepare_workspace(conf, directory):
    _, _, disk = limits(conf)
    # Fail closed before uploads as well as before container startup.
    subprocess.run(['sudo', '-n', '/usr/local/sbin/trivox-quota', str(conf['id']),
                    str(Path(directory).resolve()), str(disk)], check=True, timeout=30)


def stop(server_id):
    result = call('rm', '-f', name(server_id), check=False)
    if result.returncode and 'No such container' not in result.stderr:
        raise RuntimeError(result.stderr.strip())


def stats(server_id):
    result = call('stats', '--no-stream', '--format', '{{json .}}', name(server_id))
    record = json.loads(result.stdout)
    value = record['MemUsage'].split('/')[0].strip()
    units = {'B': 1, 'KiB': 1024, 'MiB': 1024**2, 'GiB': 1024**3,
             'kB': 1000, 'MB': 1000**2, 'GB': 1000**3}
    import re
    match = re.fullmatch(r'([\d.]+)\s*([A-Za-z]+)', value)
    memory = float(match[1]) * units[match[2]] / 1024**2
    return float(record['CPUPerc'].rstrip('%')) / (os.cpu_count() or 1), memory, int(record['PIDs'])

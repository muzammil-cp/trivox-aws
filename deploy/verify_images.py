"""Verify the local EC2 runtime images against this release without starting any sites."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from docker_runtime import IMAGES, call

SOURCES = ROOT / 'deploy' / 'containers'


def verify(runtime, dockerfile, entrypoint, launcher, version_key):
    tag = IMAGES[runtime]
    image = json.loads(call('image', 'inspect', tag).stdout)[0]
    config = image['Config']
    base = re.search(r'^ARG BASE_IMAGE=(\S+@sha256:[0-9a-f]{64})$',
                     (SOURCES / dockerfile).read_text(), re.MULTILINE)
    if not base or (config.get('Labels') or {}).get('trivox.base') != base[1]:
        raise SystemExit(f'{tag} has an outdated base. Rebuild from {dockerfile}.')
    if (image['Os'], image['Architecture']) != ('linux', 'amd64'):
        raise SystemExit(f'{tag} must be linux/amd64 for the supplied EC2 template.')
    if config['Entrypoint'] != entrypoint:
        raise SystemExit(f'Unexpected startup command in {tag}.')
    files = {entrypoint[-1]: SOURCES / Path(entrypoint[-1]).name.removeprefix('trivox-'),
             '/opt/' + launcher: SOURCES / launcher}
    expected = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in files.items()}
    result = call('run', '--rm', '--network', 'none', '--read-only', '--user', '65534:65534',
                  '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                  '--entrypoint', 'sha256sum', tag, *files)
    actual = {name: digest for digest, name in (line.split() for line in result.stdout.splitlines())}
    if actual != expected:
        raise SystemExit(f'{tag} has stale runtime files. Rebuild from {dockerfile}.')
    version = dict(item.split('=', 1) for item in config['Env'])[version_key]
    print(f"PASS {tag} {version_key}={version} {image['Id']} with matching runtime files")
    return tag, image['Id']


def verify_running(containers, expected):
    for container in containers:
        data = json.loads(call('container', 'inspect', container).stdout)[0]
        tag = data['Config']['Image']
        if tag not in expected or data['Image'] != expected[tag]:
            raise SystemExit(f"{data['Name']} uses a different image. Restart this site from the panel after updating.")
        print(f"PASS {data['Name']} uses the verified {tag} image")


def main():
    if IMAGES['html'] != IMAGES['python']:
        raise SystemExit('Expected the HTML server in the Python image.')
    return dict([
        verify('python', 'Dockerfile.python', ['python', '-u', '/opt/trivox-entrypoint.py'],
               'hosted_python.py', 'PYTHON_VERSION'),
        verify('nodejs', 'Dockerfile.node', ['node', '/opt/trivox-entrypoint.cjs'],
               'hosted_node.cjs', 'NODE_VERSION')
    ])


if __name__ == '__main__':
    try:
        images = main()
        if '--running' in sys.argv:
            containers = call('ps', '-q', '--filter', 'label=trivox.managed=true').stdout.split()
            verify_running(containers, images)
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f'Image verification failed. {exc.stderr.strip()}') from None

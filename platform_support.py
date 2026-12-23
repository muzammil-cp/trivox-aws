import ipaddress
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request

_cache = {'ip': '', 'expires': 0}
_lock = threading.Lock()


def public_ip():
    """Resolve the server's public address, with bounded requests and cached failures."""
    configured = os.environ.get('PUBLIC_IP', '').strip()
    if configured:
        try:
            address = ipaddress.ip_address(configured)
            if address.is_global:
                return str(address)
        except ValueError:
            pass
    with _lock:
        if time.monotonic() < _cache['expires']:
            return _cache['ip']
        value = ''
        for url in ('https://api.ipify.org', 'https://checkip.amazonaws.com'):
            try:
                with urllib.request.urlopen(url, timeout=3) as response:
                    address = ipaddress.ip_address(response.read(128).decode().strip())
                if address.is_global:
                    value = str(address)
                    break
            except (OSError, ValueError, UnicodeError):
                continue
        _cache.update(ip=value, expires=time.monotonic() + (300 if value else 30))
        return value


def cloudflared_asset(system=None, machine=None):
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {'x86_64': 'amd64', 'amd64': 'amd64', 'x64': 'amd64',
            'i386': '386', 'i686': '386', 'x86': '386',
            'aarch64': 'arm64', 'arm64': 'arm64',
            'armv7l': 'arm', 'armv6l': 'arm'}.get(machine)
    supported = {'windows': ('amd64', '386'), 'linux': ('amd64', '386', 'arm', 'arm64'),
                 'darwin': ('amd64', 'arm64')}
    if arch not in supported.get(system, ()):
        raise ValueError(f'No automatic cloudflared download for {system}/{machine}; install a compatible cloudflared on PATH.')
    suffix = '.exe' if system == 'windows' else '.tgz' if system == 'darwin' else ''
    return f'cloudflared-{system}-{arch}{suffix}'


def executable_works(path):
    try:
        result = subprocess.run([path, '--version'], capture_output=True, timeout=10,
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return result.returncode == 0 and b'cloudflared' in result.stdout.lower()
    except (OSError, subprocess.SubprocessError):
        return False


def ensure_cloudflared(base_dir):
    """Prefer a local or installed binary; cache downloads separately per OS and architecture."""
    local_bin = os.path.join(base_dir, 'cloudflared.exe' if os.name == 'nt' else 'cloudflared')
    if os.path.isfile(local_bin) and executable_works(local_bin):
        return local_bin
    installed = shutil.which('cloudflared')
    if installed and executable_works(installed):
        return installed
    asset = cloudflared_asset()
    cache_dir = os.path.join(base_dir, '.cloudflared', asset.removesuffix('.tgz'))
    os.makedirs(cache_dir, exist_ok=True)
    target = os.path.join(cache_dir, 'cloudflared.exe' if os.name == 'nt' else 'cloudflared')
    if os.path.isfile(target) and executable_works(target):
        return target
    with tempfile.TemporaryDirectory(dir=cache_dir) as temp:
        archive = os.path.join(temp, 'download')
        url = 'https://github.com/cloudflare/cloudflared/releases/latest/download/' + asset
        with urllib.request.urlopen(url, timeout=60) as response, open(archive, 'wb') as output:
            shutil.copyfileobj(response, output)
        candidate = os.path.join(temp, 'cloudflared.exe' if os.name == 'nt' else 'cloudflared')
        if asset.endswith('.tgz'):
            with tarfile.open(archive, 'r:gz') as bundle:
                member = next((m for m in bundle.getmembers()
                               if m.isfile() and os.path.basename(m.name) == 'cloudflared'), None)
                if member is None:
                    raise ValueError('Cloudflared archive contains no executable')
                with bundle.extractfile(member) as source, open(candidate, 'wb') as output:
                    shutil.copyfileobj(source, output)
        else:
            os.replace(archive, candidate)
        os.chmod(candidate, 0o755)
        if not executable_works(candidate):
            raise RuntimeError('Downloaded cloudflared cannot run on this platform')
        os.replace(candidate, target)
    return target



def website_network_status(port):
    """Local HTTP readiness is not a guarantee of external firewall/NAT reachability."""
    import http.client
    address = public_ip()
    host = f'[{address}]' if ':' in address else address
    result = {'public_ip': address, 'direct_url': f'http://{host}:{port}' if address and port else '',
              'http_ready': False, 'external_verified': False}
    if not port:
        result['message'] = 'No website port is assigned.'
        return result
    for local_host in ('127.0.0.1', '::1'):
        connection = http.client.HTTPConnection(local_host, int(port), timeout=2)
        try:
            connection.request('GET', '/', headers={'Host': f'{host}:{port}' if host else f'localhost:{port}'})
            response = connection.getresponse()
            result['http_status'] = response.status
            result['http_ready'] = True
            result['message'] = f'Website responds locally (HTTP {response.status}).'
            return result
        except (OSError, http.client.HTTPException):
            pass
        finally:
            connection.close()
    result['message'] = f'No HTTP response on assigned port {port}. Start the website and ensure it uses PORT={port}.'
    return result

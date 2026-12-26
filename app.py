import os
import codecs
from collections import deque
from itertools import count
import sys
import sqlite3
import threading
import time
import psutil
import subprocess
import shutil
import zipfile
import zlib
import socket
import errno
import re
import json
import mimetypes
import http.client
import urllib.parse
import glob
import tempfile
import platform
from security_support import contained, safe_extract, workspace_path, move_entries, write_entries, ExistingFiles
import docker_runtime
from panel_security import configure as configure_security
from platform_support import public_ip, ensure_cloudflared, website_network_status
from datetime import timedelta
from flask import Flask, render_template, request, redirect, url_for, session, jsonify, send_file, flash, Response, has_request_context
from flask_socketio import SocketIO, emit
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

mimetypes.add_type('text/css', '.css')
mimetypes.add_type('application/javascript', '.js')
mimetypes.add_type('image/svg+xml', '.svg')

PANEL_SESSION_COOKIE = '__Host-trivox_panel_session' if os.getenv('TRIVOX_ENV') == 'production' else 'trivox_panel_session'

app = Flask(__name__)
if os.getenv('TRIVOX_TRUST_PROXY') == '1':
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0, x_port=0)
app.config['SESSION_COOKIE_NAME'] = PANEL_SESSION_COOKIE
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=7)
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024  # 500 MB limit
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0

def dashboard_asset_version():
    # Release archives use fixed timestamps. Version the actual assets at startup.
    import hashlib
    digest = hashlib.sha256()
    for rel in ('css/style.css', 'js/app.js', 'js/security.js', 'js/panel.js',
                'img/trivox-logo.svg', 'img/server-stack.svg', 'vendor/icons.css'):
        with open(os.path.join(app.static_folder, rel), 'rb') as asset:
            digest.update(asset.read())
    return digest.hexdigest()[:16]


ASSET_VERSION = dashboard_asset_version()


@app.context_processor
def inject_asset_version():
    return {'asset_version': ASSET_VERSION}

@app.after_request
def add_static_headers(response):
    if request.path.startswith('/static/'):
        if request.path.endswith(('.svg', '.png', '.ico')):
            response.headers['Cache-Control'] = 'public, max-age=3600'
        else:
            response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
            response.headers['Pragma'] = 'no-cache'
            response.headers['Expires'] = '0'
    elif request.endpoint in ('dashboard_view', 'servers_home', 'admin', 'login'):
        response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
    if request.path.startswith('/static/'):
        if request.path.endswith('.css'):
            response.headers['Content-Type'] = 'text/css; charset=utf-8'
        elif request.path.endswith('.js'):
            response.headers['Content-Type'] = 'application/javascript; charset=utf-8'
        elif request.path.endswith('.svg'):
            response.headers['Content-Type'] = 'image/svg+xml; charset=utf-8'
    return response


from functools import wraps

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            if request.path.startswith('/api/'):
                return jsonify({'success': False, 'error': 'Authentication required', 'message': 'Authentication required'}), 401
            return redirect(url_for('login'))

        # Check suspension status
        conn = get_db()
        user = conn.execute("SELECT is_suspended FROM users WHERE username=?", (session['username'],)).fetchone()
        conn.close()

        if not user or user['is_suspended']:
            session.clear()
            if request.path.startswith('/api/'):
                return jsonify({'success': False, 'error': 'Account suspended', 'message': 'Account suspended'}), 403
            return redirect(url_for('login'))

        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        conn = get_db()
        actor = conn.execute('SELECT is_admin, is_suspended FROM users WHERE username=?', (session.get('username'),)).fetchone()
        conn.close()
        if not actor or not actor['is_admin'] or actor['is_suspended']:
            if request.path in ('/admin/stats', '/admin/users_ports', '/admin/settings', '/admin/toggle_auto_stop') or request.is_json:
                return jsonify({'success': False, 'error': 'Admin access required'}), 403
            return redirect(url_for('dashboard_view'))
        return f(*args, **kwargs)
    return decorated_function
socketio = SocketIO(app, async_mode='threading', cors_allowed_origins=os.getenv('TRIVOX_PANEL_ORIGIN') or None)

@app.errorhandler(400)
def handle_bad_request(e):
    print(f"Bad Request: {e.description}")
    return jsonify(error=str(e.description)), 400


DATA_DIR = os.path.abspath(os.getenv('TRIVOX_DATA_DIR', '.'))
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, 'database.db')
USERS_DIR = os.path.join(DATA_DIR, 'users')
SERVERS_DIR = os.path.join(DATA_DIR, 'user_servers')
LAUNCHER_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'deploy', 'containers')
DOCKER_MODE = os.getenv('TRIVOX_EXECUTION_MODE', 'local') == 'docker'
MIN_USER_PORT = 1024 if DOCKER_MODE else 1000
MAX_USER_PORT = 65535
DEFAULT_START_PORT = 5001
PANEL_PORT = 8080
PUBLIC_DOMAIN = os.getenv('TRIVOX_PANEL_ORIGIN', 'http://127.0.0.1:8080').rstrip('/')
SITES_DOMAIN = os.getenv('TRIVOX_SITES_DOMAIN', '').lower()

def get_cloudflare_public_domain():
    """Resolve the active Cloudflare Tunnel public origin from env override or cloudflared.log."""
    explicit = (os.getenv('TRIVOX_CLOUDFLARE_ORIGIN') or '').strip().rstrip('/')
    if explicit:
        return explicit
    for base in (DATA_DIR, app.root_path):
        log_path = os.path.join(base, 'cloudflared.log')
        if os.path.isfile(log_path):
            try:
                with open(log_path, 'rb') as fh:
                    fh.seek(0, os.SEEK_END)
                    size = fh.tell()
                    fh.seek(max(0, size - 32768))
                    tail = fh.read().decode('utf-8', 'replace')
                matches = re.findall(r'\\"hostname\\":\\"([a-zA-Z0-9.-]+)\\"|"hostname":"([a-zA-Z0-9.-]+)"', tail)
                for m1, m2 in reversed(matches):
                    host = (m1 or m2).strip()
                    if host and '.' in host:
                        return f'https://{host}'
            except OSError:
                pass
    return 'https://trivoxgaming-host.indevs.in'

def get_public_domain():
    env_origin = (os.getenv('TRIVOX_PANEL_ORIGIN') or '').strip().rstrip('/')
    if env_origin:
        return env_origin
    if PUBLIC_DOMAIN not in ('', 'http://127.0.0.1:8080'):
        return PUBLIC_DOMAIN
    if os.getenv('TRIVOX_MANAGED_TUNNEL') != '1' and os.getenv('TRIVOX_ENV') not in ('production', 'test'):
        if load_cloudflare_tunnel_token():
            return get_cloudflare_public_domain()
    return PUBLIC_DOMAIN

def site_url(port):
    return f'https://s{port}.{SITES_DOMAIN}/' if SITES_DOMAIN else f'{get_public_domain()}/web/{port}/'

@app.before_request
def route_site_origin():
    host = request.host.split(':')[0].lower()
    if SITES_DOMAIN and host.endswith('.' + SITES_DOMAIN):
        match = re.fullmatch(r's([0-9]+)', host[:-(len(SITES_DOMAIN) + 1)])
        if not match:
            return Response('Unknown site', status=404)
        return _forward_to_user_port(int(match.group(1)), request.path.lstrip('/'))
    if os.getenv('TRIVOX_ENV') == 'production':
        expected = urllib.parse.urlsplit(PUBLIC_DOMAIN).hostname
        if host != expected:
            return Response('Invalid host', status=400)
    if SITES_DOMAIN and request.path.startswith('/web/'):
        match = re.match(r'/web/([0-9]+)(?:/(.*))?$', request.path)
        if match:
            return redirect(site_url(int(match.group(1))) + (match.group(2) or '') + ('?' + request.query_string.decode() if request.query_string else ''), code=307)

configure_security(app)

DEFAULT_PYTHON_CMD = 'if [[ -d .git ]] && [[ "0" == "1" ]]; then git pull; fi; if [[ ! -z "" ]]; then pip install -U --prefix .local ; fi; if [[ -f /home/container/requirements.txt ]]; then pip install -U --prefix .local -r requirements.txt; fi; /usr/local/bin/python /home/container/main.py'
DEFAULT_NODE_CMD = 'if [[ -f package.json ]]; then npm install; fi; node index.js'

RUNTIME_SPECS = {
    'python': {
        'label': 'Python',
        'icon': 'fa-brands fa-python',
        'extensions': ('.py',),
        'default_file': 'main.py',
        'preferred_files': ('main.py', 'app.py', 'server.py'),
        'req_file': 'requirements.txt',
        'default_cmd': DEFAULT_PYTHON_CMD,
        'show_packages': True,
        'show_cmd': True,
        'file_label': 'Main Python File',
        'file_help': 'The entry point of your Python application or Flask/Django website.',
        'req_label': 'Requirements File',
        'req_help': 'File containing pip dependencies.',
        'extra_label': 'Additional PY Modules',
        'extra_placeholder': 'flask requests discord.py',
        'extra_help': 'Space-separated list of pip packages.',
        'binary': None,
        'install_hint': 'Python is built in.',
    },
    'nodejs': {
        'label': 'Node.js',
        'icon': 'fa-brands fa-node-js',
        'extensions': ('.js', '.mjs', '.cjs'),
        'default_file': 'index.js',
        'preferred_files': ('server.js', 'index.js', 'app.js'),
        'req_file': 'package.json',
        'default_cmd': DEFAULT_NODE_CMD,
        'show_packages': True,
        'show_cmd': True,
        'file_label': 'Main Node.js File',
        'file_help': 'The main JavaScript file to run your Node.js website or app.',
        'req_label': 'Package File (package.json)',
        'req_help': 'Node.js dependencies file (optional).',
        'extra_label': 'Additional NPM Packages',
        'extra_placeholder': 'express socket.io',
        'extra_help': 'Space-separated list of npm packages to install.',
        'binary': 'node',
        'install_hint': 'Install Node.js from https://nodejs.org/',
    },
    'html': {
        'label': 'HTML',
        'icon': 'fa-brands fa-html5',
        'extensions': ('.html', '.htm'),
        'default_file': 'index.html',
        'preferred_files': ('index.html', 'home.html'),
        'req_file': '',
        'default_cmd': '',
        'show_packages': False,
        'show_cmd': False,
        'file_label': 'Main HTML File',
        'file_help': 'Select or enter the main HTML file to serve as your static website home page.',
        'req_label': '',
        'req_help': '',
        'extra_label': '',
        'extra_placeholder': '',
        'extra_help': '',
        'binary': None,
        'install_hint': 'HTML static server is built in.',
    },
    'php': {
        'label': 'PHP',
        'icon': 'fa-brands fa-php',
        'extensions': ('.php',),
        'default_file': 'index.php',
        'preferred_files': ('index.php', 'home.php', 'app.php'),
        'req_file': 'composer.json',
        'default_cmd': 'if [[ -f composer.json ]]; then composer install; fi; php -S 0.0.0.0:$PORT index.php',
        'show_packages': True,
        'show_cmd': True,
        'file_label': 'Main PHP File',
        'file_help': 'Select or enter your main PHP file (e.g. index.php). Served via PHP built-in web server.',
        'req_label': 'Composer File (composer.json)',
        'req_help': 'PHP Composer dependencies file (optional).',
        'extra_label': 'Additional Composer Packages',
        'extra_placeholder': 'slim/slim monolog/monolog',
        'extra_help': 'Space-separated Composer packages to require (optional).',
        'binary': 'php',
        'install_hint': 'Install PHP (Windows: winget install PHP.PHP or place php.exe in runtimes/php; Linux: apt install php).',
    },
    'go': {
        'label': 'Go',
        'icon': 'fa-brands fa-golang',
        'extensions': ('.go',),
        'default_file': 'main.go',
        'preferred_files': ('main.go', 'server.go', 'app.go'),
        'req_file': 'go.mod',
        'default_cmd': 'go run .',
        'show_packages': True,
        'show_cmd': True,
        'file_label': 'Main Go File',
        'file_help': 'Your Go web entry file (e.g. main.go). Reads PORT from environment.',
        'req_label': 'Go Module File (go.mod)',
        'req_help': 'Go module manifest file (optional).',
        'extra_label': 'Extra Go Modules',
        'extra_placeholder': 'github.com/gin-gonic/gin',
        'extra_help': 'Space-separated Go modules to fetch via go get (optional).',
        'binary': 'go',
        'install_hint': 'Install Go from https://go.dev/dl/ (Windows: winget install GoLang.Go).',
    },
    'ruby': {
        'label': 'Ruby',
        'icon': 'fa-solid fa-gem',
        'extensions': ('.rb', '.ru'),
        'default_file': 'app.rb',
        'preferred_files': ('app.rb', 'server.rb', 'config.ru'),
        'req_file': 'Gemfile',
        'default_cmd': 'if [[ -f Gemfile ]]; then bundle install; fi; ruby app.rb',
        'show_packages': True,
        'show_cmd': True,
        'file_label': 'Main Ruby File',
        'file_help': 'Your Ruby web entry script (e.g. app.rb for Sinatra/Rack).',
        'req_label': 'Gemfile',
        'req_help': 'Ruby Bundler Gemfile (optional).',
        'extra_label': 'Additional Ruby Gems',
        'extra_placeholder': 'sinatra puma',
        'extra_help': 'Space-separated Ruby gems to install (optional).',
        'binary': 'ruby',
        'install_hint': 'Install Ruby from https://rubyinstaller.org/ (Windows) or apt install ruby (Linux).',
    },
    'java': {
        'label': 'Java',
        'icon': 'fa-brands fa-java',
        'extensions': ('.jar', '.java'),
        'default_file': 'app.jar',
        'preferred_files': ('app.jar', 'Main.java', 'App.java'),
        'req_file': 'pom.xml',
        'default_cmd': 'java -jar app.jar',
        'show_packages': False,
        'show_cmd': True,
        'file_label': 'Main Java / JAR File',
        'file_help': 'Select a runnable .jar or .java file (receives PORT and SERVER_PORT env vars).',
        'req_label': '',
        'req_help': '',
        'extra_label': '',
        'extra_placeholder': '',
        'extra_help': '',
        'binary': 'java',
        'install_hint': 'Install Java JDK from https://adoptium.net/ (Windows: winget install EclipseAdoptium.Temurin.21.JDK).',
    },
    'dotnet': {
        'label': 'C# / .NET',
        'icon': 'fa-solid fa-code',
        'extensions': ('.csproj', '.dll', '.cs'),
        'default_file': 'app.csproj',
        'preferred_files': ('app.csproj', 'Program.cs'),
        'req_file': '',
        'default_cmd': 'dotnet run --urls http://0.0.0.0:$PORT',
        'show_packages': False,
        'show_cmd': True,
        'file_label': 'Main .NET Project / DLL / CS File',
        'file_help': 'Select a .csproj, .dll, or Program.cs (receives ASPNETCORE_URLS and PORT).',
        'req_label': '',
        'req_help': '',
        'extra_label': '',
        'extra_placeholder': '',
        'extra_help': '',
        'binary': 'dotnet',
        'install_hint': 'Install .NET SDK from https://dotnet.microsoft.com/',
    },
}

if DOCKER_MODE:
    RUNTIME_SPECS = {k: v for k, v in RUNTIME_SPECS.items() if k in docker_runtime.IMAGES}
VALID_RUNTIMES = tuple(RUNTIME_SPECS.keys())
DEFAULT_STARTUP_FILES = {k: v['default_file'] for k, v in RUNTIME_SPECS.items()}

@app.context_processor
def inject_runtime_choices():
    return {
        'runtime_choices': [(k, v['label'], v['icon']) for k, v in RUNTIME_SPECS.items()
                            if not DOCKER_MODE or k in docker_runtime.IMAGES]
    }

def find_runtime_binary(name):
    """Locate a runtime binary on PATH, local runtimes/ folder, or standard Windows/Linux install paths."""
    found = shutil.which(name)
    if found:
        return found

    base_dir = os.path.dirname(os.path.abspath(__file__))
    exe_name = f"{name}.exe" if os.name == 'nt' else name
    local_candidate = os.path.join(base_dir, 'runtimes', name, exe_name)
    if os.path.exists(local_candidate):
        return local_candidate

    extra_globs = {
        'php': [
            r'C:\php\php.exe', r'C:\xampp\php\php.exe',
            r'C:\laragon\bin\php\*\php.exe', r'C:\wamp64\bin\php\*\php.exe',
            r'C:\tools\php*\php.exe', r'C:\Program Files\PHP\*\php.exe',
        ],
        'go': [r'C:\Program Files\Go\bin\go.exe', '/usr/local/go/bin/go'],
        'ruby': [r'C:\Ruby*\bin\ruby.exe'],
        'java': [r'C:\Program Files\Java\*\bin\java.exe', r'C:\Program Files\Eclipse Adoptium\*\bin\java.exe'],
        'dotnet': [r'C:\Program Files\dotnet\dotnet.exe'],
        'node': [r'C:\Program Files\nodejs\node.exe'],
        'composer': [r'C:\ProgramData\ComposerSetup\bin\composer.bat', r'C:\ProgramData\ComposerSetup\bin\composer'],
    }.get(name, [])

    for pattern in extra_globs:
        matches = sorted(glob.glob(pattern), reverse=True)
        for m in matches:
            if os.path.isfile(m):
                return m
    return None

def get_installed_runtimes():
    if DOCKER_MODE:
        return {rt: rt in docker_runtime.IMAGES for rt in RUNTIME_SPECS}
    status = {}
    for rt, spec in RUNTIME_SPECS.items():
        bin_name = spec.get('binary')
        status[rt] = True if bin_name is None else bool(find_runtime_binary(bin_name))
    return status

HTML_SERVER_SCRIPT = r'''
import os
import re
import sys
import socket
import urllib.parse
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

serve_dir = os.path.abspath(sys.argv[1])
entry_file = sys.argv[2]
port = int(os.environ.get('PORT', sys.argv[3]))

class CustomHTMLHandler(SimpleHTTPRequestHandler):
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        '.css': 'text/css; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
        '.mjs': 'application/javascript; charset=utf-8',
        '.html': 'text/html; charset=utf-8',
        '.htm': 'text/html; charset=utf-8',
        '.svg': 'image/svg+xml',
        '.json': 'application/json; charset=utf-8',
        '.webmanifest': 'application/manifest+json',
        '.woff': 'font/woff',
        '.woff2': 'font/woff2',
        '.ttf': 'font/ttf',
        '.otf': 'font/otf',
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.gif': 'image/gif',
        '.webp': 'image/webp',
        '.avif': 'image/avif',
        '.ico': 'image/x-icon',
        '.mp4': 'video/mp4',
        '.m4v': 'video/mp4',
        '.webm': 'video/webm',
        '.ogv': 'video/ogg',
        '.mov': 'video/quicktime',
        '.mp3': 'audio/mpeg',
        '.m4a': 'audio/mp4',
        '.ogg': 'audio/ogg',
        '.oga': 'audio/ogg',
        '.opus': 'audio/ogg',
        '.wav': 'audio/wav',
        '.aac': 'audio/aac',
        '.flac': 'audio/flac',
        '.vtt': 'text/vtt; charset=utf-8',
        '.csv': 'text/csv; charset=utf-8',
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=serve_dir, **kwargs)

    def end_headers(self):
        self.send_header('Cache-Control', 'no-cache, must-revalidate')
        self.send_header('Accept-Ranges', 'bytes')
        super().end_headers()

    def _rewrite_root(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path in ('', '/'):
            quoted = '/' + urllib.parse.quote(entry_file.lstrip('/'))
            self.path = quoted + (('?' + parsed.query) if parsed.query else '')

    def _parse_range(self, total, mtime):
        raw = self.headers.get('Range', '')
        match = re.fullmatch(r'bytes=(\d{0,18})-(\d{0,18})', raw.strip())
        if not match or (not match.group(1) and not match.group(2)):
            return None
        if_range = self.headers.get('If-Range', '').strip()
        if if_range:
            last_mod = self.date_time_string(mtime)
            if if_range != last_mod:
                return None
        start_s, end_s = match.group(1), match.group(2)
        if not start_s:
            suffix = int(end_s)
            if suffix <= 0:
                return False
            start = max(0, total - suffix)
            end = total - 1
        else:
            start = int(start_s)
            end = min(total - 1, int(end_s)) if end_s else total - 1
        if start >= total or start > end:
            return False
        return (start, end)

    def _serve_range_if_requested(self):
        raw_range = self.headers.get('Range')
        if not raw_range:
            return False
        target = self.translate_path(self.path)
        if not os.path.isfile(target):
            return False
        try:
            fs = os.stat(target)
        except OSError:
            return False
        total = fs.st_size
        parsed = self._parse_range(total, fs.st_mtime)
        if parsed is None:
            return False
        if parsed is False:
            self.send_response(416)
            self.send_header('Content-Range', f'bytes */{total}')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return True
        start, end = parsed
        length = end - start + 1
        ctype = self.guess_type(target)
        try:
            with open(target, 'rb') as f:
                f.seek(start)
                self.send_response(206)
                self.send_header('Content-Type', ctype)
                self.send_header('Content-Range', f'bytes {start}-{end}/{total}')
                self.send_header('Content-Length', str(length))
                self.send_header('Last-Modified', self.date_time_string(fs.st_mtime))
                self.end_headers()
                remaining = length
                while remaining > 0:
                    chunk = f.read(min(65536, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        return True

    def do_GET(self):
        self._rewrite_root()
        if self._serve_range_if_requested():
            return
        try:
            super().do_GET()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_HEAD(self):
        self._rewrite_root()
        super().do_HEAD()

    def log_message(self, format, *args):
        sys.stdout.write("%s - [%s] %s\n" % (self.address_string(), self.log_date_time_string(), format % args))
        sys.stdout.flush()

class DualStackServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = (os.name != 'nt')
    def server_bind(self):
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except OSError:
            pass
        super().server_bind()

try:
    httpd = DualStackServer(('::', port), CustomHTMLHandler)
except OSError:
    ThreadingHTTPServer.allow_reuse_address = (os.name != 'nt')
    httpd = ThreadingHTTPServer(('0.0.0.0', port), CustomHTMLHandler)

print(f"[HTML] Serving '{entry_file}' from {serve_dir}", flush=True)
print(f"[HTML] Website running at http://localhost:{port}", flush=True)
httpd.serve_forever()
'''

def list_user_runtime_files(user_dir):
    """List candidate entry files in user_dir categorized by runtime."""
    files_by_runtime = {rt: [] for rt in VALID_RUNTIMES}
    if not os.path.exists(user_dir):
        return files_by_runtime
    skip_dirs = {'node_modules', '.git', '__pycache__', '.local', 'venv', '.venv', 'vendor', 'bin', 'obj'}
    for root_dir, dirs, filenames in os.walk(user_dir):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in filenames:
            lower = fname.lower()
            rel = os.path.relpath(os.path.join(root_dir, fname), user_dir).replace('\\', '/')
            for rt, spec in RUNTIME_SPECS.items():
                if lower.endswith(spec['extensions']):
                    files_by_runtime[rt].append(rel)
    for key in files_by_runtime:
        files_by_runtime[key].sort(key=lambda p: ('/' in p, p.lower()))
    return files_by_runtime

def build_display_command(runtime_type, startup_file, port):
    if runtime_type == 'nodejs':
        return f"node {startup_file} (PORT={port})"
    if runtime_type == 'html':
        return f"Serve HTML: {startup_file} (http://localhost:{port})"
    if runtime_type == 'php':
        return f"php -S 0.0.0.0:{port} ({startup_file})"
    if runtime_type == 'go':
        return f"go run {startup_file} (PORT={port})"
    if runtime_type == 'ruby':
        return f"ruby {startup_file} (PORT={port})"
    if runtime_type == 'java':
        return f"java -jar {startup_file} (PORT={port})" if startup_file.lower().endswith('.jar') else f"java {startup_file} (PORT={port})"
    if runtime_type == 'dotnet':
        return f"dotnet run {startup_file} (http://0.0.0.0:{port})"
    return f"python {startup_file}"

def adapt_user_startup_for_runtime(user_dir, new_runtime, current_file, current_req, current_cmd):
    """Adjust startup_file/requirements_file/startup_command when switching runtime if current values belong to another runtime."""
    spec = RUNTIME_SPECS.get(new_runtime, RUNTIME_SPECS['python'])
    files_map = list_user_runtime_files(user_dir)
    cur_file = (current_file or '').strip()
    cur_lower = cur_file.lower()

    if not cur_lower.endswith(spec['extensions']):
        detected = files_map.get(new_runtime, [])
        pref = next((f for f in detected if os.path.basename(f).lower() in [p.lower() for p in spec['preferred_files']]), None)
        cur_file = pref or (detected[0] if detected else spec['default_file'])

    known_req_files = {s['req_file'] for s in RUNTIME_SPECS.values() if s['req_file']}
    if spec['req_file']:
        req = spec['req_file'] if (not current_req or current_req in known_req_files) else current_req
    else:
        req = current_req or ''

    known_default_cmds = {s['default_cmd'] for s in RUNTIME_SPECS.values() if s['default_cmd']}
    if not current_cmd or current_cmd in known_default_cmds or '/usr/local/bin/python' in current_cmd or 'npm install' in current_cmd:
        cmd = spec['default_cmd']
    else:
        cmd = current_cmd

    return cur_file, req, cmd

# Ensure users directory exists
if not os.path.exists(USERS_DIR):
    os.makedirs(USERS_DIR)

def get_bound_ports_on_system():
    """Return set of TCP ports currently listening on the machine."""
    bound = set()
    try:
        for c in psutil.net_connections(kind='tcp'):
            if c.laddr and c.status == 'LISTEN':
                bound.add(c.laddr.port)
    except (psutil.AccessDenied, OSError):
        pass
    return bound

def is_port_bound_on_system(port):
    """Check whether a TCP port is currently bound on IPv4 or IPv6."""
    if port in get_bound_ports_on_system():
        return True
    checks = [(socket.AF_INET, ('0.0.0.0', port))]
    if getattr(socket, 'has_ipv6', False):
        checks.append((socket.AF_INET6, ('::', port)))
    in_use_errnos = {
        getattr(errno, 'EADDRINUSE', 98),
        getattr(errno, 'WSAEADDRINUSE', 10048),
        getattr(errno, 'EACCES', 13),
        getattr(errno, 'WSAEACCES', 10013),
    }
    for fam, addr in checks:
        try:
            s = socket.socket(fam, socket.SOCK_STREAM)
        except OSError:
            continue
        with s:
            try:
                s.bind(addr)
            except OSError as e:
                if e.errno in in_use_errnos or getattr(e, 'winerror', None) in (10048, 10013):
                    return True
    return False

def find_free_port(conn, start_port=DEFAULT_START_PORT, exclude_username=None, exclude_server_id=None):
    """Find the lowest free 4+ digit port not used by any server/user, not blocked, and not bound on system."""
    if exclude_server_id is not None:
        used_rows = conn.execute(
            "SELECT port FROM servers WHERE port IS NOT NULL AND id != ?",
            (exclude_server_id,)
        ).fetchall()
        legacy_rows = conn.execute(
            "SELECT u.port FROM users u WHERE u.port IS NOT NULL AND NOT EXISTS (SELECT 1 FROM servers s WHERE s.user_id = u.id)"
        ).fetchall()
    elif exclude_username:
        used_rows = conn.execute(
            "SELECT s.port FROM servers s JOIN users u ON s.user_id = u.id WHERE s.port IS NOT NULL AND u.username != ?",
            (exclude_username,)
        ).fetchall()
        legacy_rows = conn.execute(
            "SELECT port FROM users WHERE port IS NOT NULL AND username != ? AND NOT EXISTS (SELECT 1 FROM servers s WHERE s.user_id = users.id)",
            (exclude_username,)
        ).fetchall()
    else:
        used_rows = conn.execute("SELECT port FROM servers WHERE port IS NOT NULL").fetchall()
        legacy_rows = conn.execute(
            "SELECT u.port FROM users u WHERE u.port IS NOT NULL AND NOT EXISTS (SELECT 1 FROM servers s WHERE s.user_id = u.id)"
        ).fetchall()

    used_ports = {row[0] for row in used_rows} | {row[0] for row in legacy_rows}
    blocked_ports = {row[0] for row in conn.execute("SELECT port FROM blocked_ports").fetchall()}
    system_bound = get_bound_ports_on_system()

    candidates = list(range(start_port, MAX_USER_PORT + 1)) + list(range(MIN_USER_PORT, start_port))
    for candidate in candidates:
        if candidate in used_ports or candidate in blocked_ports or candidate == PANEL_PORT or candidate in system_bound:
            continue
        if not is_port_bound_on_system(candidate):
            return candidate
    return None

def validate_port_for_user(conn, raw_port, current_username=None, current_port=None, include_owner=False, exclude_server_id=None):
    """Validate a user-editable port number (4+ digits, unblocked, unique across servers, not bound)."""
    raw_str = '' if raw_port is None else str(raw_port).strip()
    if not raw_str.isdigit():
        return False, None, f"Invalid port number. Only port numbers with at least 4 digits ({MIN_USER_PORT} - {MAX_USER_PORT}) are allowed. Please change the port number."

    port_val = int(raw_str)
    if port_val < MIN_USER_PORT or port_val > MAX_USER_PORT:
        return False, None, f"Port number must be at least 4 digits ({MIN_USER_PORT} - {MAX_USER_PORT}). Please change the port number."

    if conn.execute("SELECT 1 FROM blocked_ports WHERE port=?", (port_val,)).fetchone():
        return False, None, f"Port {port_val} is blocked by admin. Please change the port number."

    effective_excl_id = exclude_server_id
    if effective_excl_id is None and current_username is not None:
        prim = conn.execute(
            "SELECT s.id FROM servers s JOIN users u ON s.user_id = u.id WHERE u.username=? ORDER BY s.id ASC LIMIT 1",
            (current_username,)
        ).fetchone()
        if prim:
            effective_excl_id = prim[0]

    if effective_excl_id is not None:
        other = conn.execute(
            "SELECT u.username, s.name FROM servers s JOIN users u ON s.user_id = u.id WHERE s.port=? AND s.id != ?",
            (port_val, effective_excl_id)
        ).fetchone()
    else:
        other = conn.execute(
            "SELECT u.username, s.name FROM servers s JOIN users u ON s.user_id = u.id WHERE s.port=?",
            (port_val,)
        ).fetchone()

    if other:
        same_owner = (current_username is not None and other[0] == current_username)
        if same_owner:
            owner_hint = f" ({other[1]})" if include_owner else ""
            return False, None, f"Port {port_val} is already used by another server{owner_hint}. Please change the port number."
        owner_hint = f" ({other[0]})" if include_owner else ""
        return False, None, f"Port {port_val} is already used by another user{owner_hint}. Please change the port number."

    if port_val != current_port and (port_val == PANEL_PORT or is_port_bound_on_system(port_val)):
        return False, None, f"Port {port_val} is currently in use on the system. Please change the port number."

    return True, port_val, None

def get_server_abs_dir(server_dir_value):
    return os.path.abspath(server_dir_value)

def sync_primary_server_to_user(conn, user_id):
    """Mirror primary server attributes back onto users row for backwards compatibility."""
    prim = conn.execute(
        """SELECT cpu_limit, mem_limit, disk_limit,
                  startup_file, requirements_file, extra_packages, startup_command,
                  port, runtime_type, runtime_locked
           FROM servers WHERE user_id=? ORDER BY id ASC LIMIT 1""",
        (user_id,)
    ).fetchone()
    any_running = conn.execute(
        "SELECT 1 FROM servers WHERE user_id=? AND is_running=1 LIMIT 1",
        (user_id,)
    ).fetchone() is not None
    if prim:
        conn.execute(
            """UPDATE users SET
                cpu_limit=?, mem_limit=?, disk_limit=?,
                startup_file=?, requirements_file=?, extra_packages=?, startup_command=?,
                port=?, is_running=?, runtime_type=?, runtime_locked=?
               WHERE id=?""",
            (
                prim[0], prim[1], prim[2],
                prim[3], prim[4], prim[5], prim[6],
                prim[7], 1 if any_running else 0, prim[8], prim[9],
                user_id
            )
        )
    else:
        conn.execute("UPDATE users SET port=NULL, is_running=0 WHERE id=?", (user_id,))

def _next_server_slot(conn, user_id, username):
    existing = conn.execute(
        "SELECT name, server_dir FROM servers WHERE user_id=? ORDER BY id ASC",
        (user_id,)
    ).fetchall()
    used_names = {row[0] for row in existing}
    used_dirs = {os.path.normpath(row[1]) for row in existing}

    idx = 1
    while f"Server {idx}" in used_names:
        idx += 1
    name = f"Server {idx}"

    primary_dir = os.path.normpath(os.path.join(USERS_DIR, username))
    if primary_dir not in used_dirs:
        server_dir = primary_dir
    else:
        d_idx = max(2, idx)
        while True:
            candidate = os.path.normpath(os.path.join(SERVERS_DIR, username, f"server_{d_idx}"))
            if candidate not in used_dirs and not os.path.exists(candidate):
                server_dir = candidate
                break
            d_idx += 1
    return name, server_dir

def provision_servers_for_user(conn, user_id, target_count, seed_defaults=None, first_port=None):
    """Create missing servers for user_id until existing count reaches target_count."""
    user_row = conn.execute(
        """SELECT username, cpu_limit, mem_limit, disk_limit,
                  startup_file, requirements_file, extra_packages, startup_command,
                  runtime_type, runtime_locked
           FROM users WHERE id=?""",
        (user_id,)
    ).fetchone()
    if not user_row:
        return []

    username = user_row[0]
    existing = conn.execute("SELECT * FROM servers WHERE user_id=? ORDER BY id ASC", (user_id,)).fetchall()
    created_ids = []

    if seed_defaults is None:
        prim = conn.execute(
            """SELECT cpu_limit, mem_limit, disk_limit, runtime_type, runtime_locked,
                      startup_file, requirements_file, extra_packages, startup_command
               FROM servers WHERE user_id=? ORDER BY id ASC LIMIT 1""",
            (user_id,)
        ).fetchone()
        if prim:
            rt = prim[3] if prim[3] in VALID_RUNTIMES else 'python'
            seed_defaults = {
                'cpu_limit': prim[0],
                'mem_limit': prim[1],
                'disk_limit': prim[2],
                'runtime_type': rt,
                'runtime_locked': prim[4] or 0,
                'startup_file': RUNTIME_SPECS[rt]['default_file'],
                'requirements_file': RUNTIME_SPECS[rt]['req_file'],
                'extra_packages': '',
                'startup_command': RUNTIME_SPECS[rt]['default_cmd'],
            }
        else:
            rt = user_row[8] if user_row[8] in VALID_RUNTIMES else 'python'
            seed_defaults = {
                'cpu_limit': user_row[1] if user_row[1] is not None else 100.0,
                'mem_limit': user_row[2] if user_row[2] is not None else 512.0,
                'disk_limit': user_row[3] if user_row[3] is not None else 200.0,
                'runtime_type': rt,
                'runtime_locked': user_row[9] or 0,
                'startup_file': user_row[4] or RUNTIME_SPECS[rt]['default_file'],
                'requirements_file': user_row[5] if user_row[5] is not None else RUNTIME_SPECS[rt]['req_file'],
                'extra_packages': user_row[6] or '',
                'startup_command': user_row[7] if user_row[7] is not None else RUNTIME_SPECS[rt]['default_cmd'],
            }

    needed = max(0, int(target_count) - len(existing))
    for i in range(needed):
        srv_name, srv_dir = _next_server_slot(conn, user_id, username)
        os.makedirs(srv_dir, exist_ok=True)
        port_val = first_port if (i == 0 and first_port is not None) else find_free_port(conn)
        if port_val is None:
            raise RuntimeError('No free user port')
        rt = seed_defaults['runtime_type'] if seed_defaults['runtime_type'] in VALID_RUNTIMES else 'python'
        s_file = seed_defaults.get('startup_file') or RUNTIME_SPECS[rt]['default_file']
        s_req = seed_defaults.get('requirements_file')
        if s_req is None:
            s_req = RUNTIME_SPECS[rt]['req_file']
        s_cmd = seed_defaults.get('startup_command')
        if s_cmd is None:
            s_cmd = RUNTIME_SPECS[rt]['default_cmd']

        cur = conn.execute(
            """INSERT INTO servers (
                user_id, name, server_dir,
                cpu_limit, mem_limit, disk_limit,
                startup_file, requirements_file, extra_packages, startup_command,
                port, is_running, runtime_type, runtime_locked
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)""",
            (
                user_id, srv_name, srv_dir,
                seed_defaults['cpu_limit'], seed_defaults['mem_limit'], seed_defaults['disk_limit'],
                s_file, s_req, seed_defaults.get('extra_packages', ''), s_cmd,
                port_val, rt, seed_defaults.get('runtime_locked', 0)
            )
        )
        created_ids.append(cur.lastrowid)

    sync_primary_server_to_user(conn, user_id)
    return created_ids

def migrate_user_servers(conn):
    """Ensure existing users with max_servers >= 1 have matching rows in servers table."""
    users = conn.execute(
        """SELECT id, username, port, cpu_limit, mem_limit, disk_limit,
                  startup_file, requirements_file, extra_packages, startup_command,
                  runtime_type, runtime_locked, COALESCE(max_servers, 1)
           FROM users ORDER BY id ASC"""
    ).fetchall()
    for row in users:
        (user_id, username, user_port, cpu_l, mem_l, disk_l,
         s_file, s_req, s_extra, s_cmd, rt, rt_lock, max_srvs) = row
        existing_cnt = conn.execute("SELECT COUNT(*) FROM servers WHERE user_id=?", (user_id,)).fetchone()[0]
        if existing_cnt == 0 and max_srvs >= 1:
            rt_clean = rt if rt in VALID_RUNTIMES else 'python'
            seed = {
                'cpu_limit': cpu_l if cpu_l is not None else 100.0,
                'mem_limit': mem_l if mem_l is not None else 512.0,
                'disk_limit': disk_l if disk_l is not None else 200.0,
                'runtime_type': rt_clean,
                'runtime_locked': rt_lock or 0,
                'startup_file': s_file or RUNTIME_SPECS[rt_clean]['default_file'],
                'requirements_file': s_req if s_req is not None else RUNTIME_SPECS[rt_clean]['req_file'],
                'extra_packages': s_extra or '',
                'startup_command': s_cmd if s_cmd is not None else RUNTIME_SPECS[rt_clean]['default_cmd'],
            }
            provision_servers_for_user(conn, user_id, max_srvs, seed_defaults=seed, first_port=user_port)

def ensure_server_port(conn, server_id):
    """Return a valid assigned port for server_id, auto-assigning a free one if missing/invalid/blocked/duplicate."""
    row = conn.execute("SELECT user_id, port FROM servers WHERE id=?", (server_id,)).fetchone()
    if not row:
        return None
    user_id, current_port = row[0], row[1]
    blocked = current_port is not None and conn.execute("SELECT 1 FROM blocked_ports WHERE port=?", (current_port,)).fetchone() is not None
    duplicate = current_port is not None and conn.execute(
        "SELECT 1 FROM servers WHERE port=? AND id!=?", (current_port, server_id)
    ).fetchone() is not None

    if (
        current_port is not None
        and MIN_USER_PORT <= current_port <= MAX_USER_PORT
        and current_port != PANEL_PORT
        and not blocked
        and not duplicate
    ):
        return current_port

    new_port = find_free_port(conn, exclude_server_id=server_id)
    if new_port is not None:
        conn.execute("UPDATE servers SET port=? WHERE id=?", (new_port, server_id))
        sync_primary_server_to_user(conn, user_id)
    return new_port

def ensure_user_port(conn, username):
    """Return a valid assigned port for username's primary server."""
    row = conn.execute(
        "SELECT s.id FROM servers s JOIN users u ON s.user_id = u.id WHERE u.username=? ORDER BY s.id ASC LIMIT 1",
        (username,)
    ).fetchone()
    if row:
        return ensure_server_port(conn, row[0])
    return None

def ensure_all_servers_have_ports(conn):
    """Ensure every server has a unique, unblocked 4+ digit port number and sync primary server fields."""
    blocked_ports = {row[0] for row in conn.execute("SELECT port FROM blocked_ports").fetchall()}
    rows = conn.execute("SELECT id, user_id, port FROM servers ORDER BY id ASC").fetchall()
    seen_ports = set()
    touched_users = set()
    for srv_id, user_id, port in rows:
        valid = (
            port is not None
            and MIN_USER_PORT <= port <= MAX_USER_PORT
            and port != PANEL_PORT
            and port not in blocked_ports
            and port not in seen_ports
        )
        if valid:
            seen_ports.add(port)
        else:
            new_port = find_free_port(conn, exclude_server_id=srv_id)
            if new_port is not None:
                conn.execute("UPDATE servers SET port=? WHERE id=?", (new_port, srv_id))
                seen_ports.add(new_port)
                touched_users.add(user_id)
    for uid in touched_users:
        sync_primary_server_to_user(conn, uid)

def ensure_all_users_have_ports(conn):
    migrate_user_servers(conn)
    ensure_all_servers_have_ports(conn)

# --- Database Setup ---
def connect_db():
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.execute("PRAGMA busy_timeout=30000")
    return conn

def init_db():
    if not os.path.exists(SERVERS_DIR):
        os.makedirs(SERVERS_DIR, exist_ok=True)
    conn = connect_db()
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    except sqlite3.DatabaseError:
        pass
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            cpu_limit REAL DEFAULT 100.0,
            mem_limit REAL DEFAULT 512.0,
            disk_limit REAL DEFAULT 200.0,
            is_suspended INTEGER DEFAULT 0,
            startup_file TEXT DEFAULT 'main.py',
            requirements_file TEXT DEFAULT 'requirements.txt',
            extra_packages TEXT DEFAULT '',
            startup_command TEXT DEFAULT 'if [[ -d .git ]] && [[ "0" == "1" ]]; then git pull; fi; if [[ ! -z "" ]]; then pip install -U --prefix .local ; fi; if [[ -f /home/container/requirements.txt ]]; then pip install -U --prefix .local -r requirements.txt; fi; /usr/local/bin/python /home/container/main.py',
            port INTEGER,
            is_running INTEGER DEFAULT 0,
            runtime_type TEXT DEFAULT 'python',
            runtime_locked INTEGER DEFAULT 0,
            max_servers INTEGER DEFAULT 1
        )
    ''')

    c.execute('''
        CREATE TABLE IF NOT EXISTS servers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            server_dir TEXT NOT NULL,
            cpu_limit REAL DEFAULT 100.0,
            mem_limit REAL DEFAULT 512.0,
            disk_limit REAL DEFAULT 200.0,
            startup_file TEXT DEFAULT 'main.py',
            requirements_file TEXT DEFAULT 'requirements.txt',
            extra_packages TEXT DEFAULT '',
            startup_command TEXT DEFAULT 'if [[ -d .git ]] && [[ "0" == "1" ]]; then git pull; fi; if [[ ! -z "" ]]; then pip install -U --prefix .local ; fi; if [[ -f /home/container/requirements.txt ]]; then pip install -U --prefix .local -r requirements.txt; fi; /usr/local/bin/python /home/container/main.py',
            port INTEGER,
            is_running INTEGER DEFAULT 0,
            runtime_type TEXT DEFAULT 'python',
            runtime_locked INTEGER DEFAULT 0,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')

    # Preserve user intent independently of transient container exits.
    if 'resume_on_boot' not in {row[1] for row in c.execute('PRAGMA table_info(servers)')}:
        if not conn.in_transaction:
            c.execute('BEGIN IMMEDIATE')
        c.execute('ALTER TABLE servers ADD COLUMN resume_on_boot INTEGER NOT NULL DEFAULT 0')
        c.execute('UPDATE servers SET resume_on_boot=1 WHERE is_running=1')

    for alter_sql in [
        "ALTER TABLE users ADD COLUMN port INTEGER",
        "ALTER TABLE users ADD COLUMN is_running INTEGER DEFAULT 0",
        "ALTER TABLE users ADD COLUMN runtime_type TEXT DEFAULT 'python'",
        "ALTER TABLE users ADD COLUMN runtime_locked INTEGER DEFAULT 0",
        "ALTER TABLE users ADD COLUMN max_servers INTEGER DEFAULT 1",
    ]:
        try:
            c.execute(alter_sql)
        except sqlite3.OperationalError:
            pass

    c.execute('''
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    ''')

    c.execute('''
        CREATE TABLE IF NOT EXISTS blocked_ports (
            port INTEGER PRIMARY KEY
        )
    ''')

    # Set default auto_stop
    c.execute("SELECT * FROM settings WHERE key='auto_stop_enabled'")
    if not c.fetchone():
        c.execute("INSERT INTO settings (key, value) VALUES ('auto_stop_enabled', '1')")

    # Repair old assignments before enforcing the race-safe uniqueness constraint.
    ensure_all_users_have_ports(conn)
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS unique_trivox_server_port ON servers(port) WHERE port IS NOT NULL")
    conn.commit()
    conn.close()

if os.getenv('TRIVOX_SKIP_INIT') != '1':
    init_db()

def get_db():
    conn = connect_db()
    conn.row_factory = sqlite3.Row
    return conn

# --- Helpers ---
def get_persistent_port(target):
    conn = connect_db()
    if isinstance(target, int):
        port = ensure_server_port(conn, target)
    else:
        port = ensure_user_port(conn, target)
    conn.commit()
    conn.close()
    return port

def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('', 0))
        return s.getsockname()[1]

# Global to track the main dashboard tunnel process
main_tunnel_pid = None

def _extract_token_id(token_value):
    if not token_value:
        return None
    return token_value[60:80] if len(token_value) > 80 else token_value

def kill_user_tunnels(username=None, server_dir=None):
    # The single tunnel belongs to systemd. Tenant operations never stop it.
    return


def _in_target_dir(path_val, target_dir):
    if not path_val:
        return False
    try:
        return os.path.commonpath([path_val, target_dir]) == target_dir
    except ValueError:
        return False

def _kill_processes_in_dirs(target_dirs, label=''):
    abs_dirs = [os.path.normcase(os.path.abspath(d)) for d in target_dirs if d]
    if not abs_dirs:
        return
    tracked_bins = ('python', 'node', 'php', 'ruby', 'go', 'java', 'dotnet')
    killed = []
    for proc in psutil.process_iter(['name', 'cmdline', 'cwd']):
        try:
            pname = (proc.info['name'] or '').lower()
            if any(b in pname for b in tracked_bins):
                try:
                    proc_cwd = os.path.normcase(os.path.abspath(proc.cwd()))
                except Exception:
                    proc_cwd = ""

                cmdline = os.path.normcase(" ".join(proc.info.get('cmdline') or []))
                matched = any(_in_target_dir(proc_cwd, d) or (d in cmdline) for d in abs_dirs)
                if matched and proc.pid != os.getpid():
                    print(f"[*] Killing stale process ({pname}) for {label or abs_dirs[0]} (PID: {proc.pid})")
                    proc.kill()
                    killed.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    if killed:
        try:
            psutil.wait_procs(killed, timeout=3)
        except Exception:
            pass

def kill_user_python_processes(username, server_dir=None):
    if DOCKER_MODE:
        return
    """Kills any running runtime processes associated with a server directory or user."""
    if server_dir:
        _kill_processes_in_dirs([server_dir], label=server_dir)
        return
    if not username:
        return
    try:
        conn = connect_db()
        dirs = [r[0] for r in conn.execute(
            "SELECT s.server_dir FROM servers s JOIN users u ON s.user_id = u.id WHERE u.username=?",
            (username,)
        ).fetchall()]
        conn.close()
    except Exception:
        dirs = []
    if not dirs:
        dirs = [os.path.join(USERS_DIR, username)]
    _kill_processes_in_dirs(dirs, label=username)

# Keep a bounded transcript independently of process metrics. Each launch gets
# a fresh log, so a late reader cannot write into a replacement process's log.
class ConsoleLog:
    MAX_CHARS = 256 * 1024
    MAX_MESSAGES = 1000

    def __init__(self):
        self.messages = deque()
        self.size = 0
        self.stopped = False

    def append(self, message):
        self.messages.append(message)
        self.size += len(message['data'])
        while len(self.messages) > self.MAX_MESSAGES or self.size > self.MAX_CHARS:
            self.size -= len(self.messages.popleft()['data'])


console_lock = threading.RLock()
console_logs = {}
console_sequence = count(time.time_ns() // 1000)


def console_write(room, text, source=None):
    if not text:
        return
    with console_lock:
        log = console_logs.get(room)
        if source is not None and (log is not source or source.stopped):
            return
        if log is None:
            log = console_logs[room] = ConsoleLog()
        message = {'seq': next(console_sequence), 'data': text[-ConsoleLog.MAX_CHARS:]}
        log.append(message)
        socketio.emit('console_output', message, to=room)


def console_history(room, after):
    with console_lock:
        log = console_logs.get(room)
        if not log or not log.messages:
            return []
        if not isinstance(after, int):
            after = 0
        return [message for message in log.messages if message['seq'] > after]


# --- Process Manager ---
class ProcessManager:
    def __init__(self):
        self.processes = {} # server_id (or legacy str key) -> { 'process': Popen, 'pid': int, ... }
        self.limits = {}
        self._locks_guard = threading.Lock()
        self._server_locks = {}
        self._starting = {}

    def _get_lock(self, proc_key):
        with self._locks_guard:
            lock = self._server_locks.get(proc_key)
            if lock is None:
                lock = threading.RLock()
                self._server_locks[proc_key] = lock
            return lock

    def _room_for(self, proc_key):
        return f"room_srv_{proc_key}" if isinstance(proc_key, int) else f"room_{proc_key}"

    def _register_process(self, proc_key, process, server_dir=None, room=None):
        try:
            proc = psutil.Process(process.pid)
            proc.cpu_percent(None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            # A short-lived script may exit before registration. Drain its pipe anyway.
            proc = None
        room_name = room or self._room_for(proc_key)

        self.processes[proc_key] = {
            'process': process,
            'pid': process.pid,
            'psutil_proc': proc,
            'proc_cache': {process.pid: proc},
            'server_dir': server_dir,
            'room': room_name
        }

        with console_lock:
            log = console_logs.setdefault(room_name, ConsoleLog())
        threading.Thread(target=self._read_output, args=(room_name, process, log), daemon=True).start()

        try:
            conn = connect_db()
            if isinstance(proc_key, int):
                conn.execute("UPDATE servers SET is_running=1, resume_on_boot=1 WHERE id=?", (proc_key,))
                urow = conn.execute("SELECT user_id FROM servers WHERE id=?", (proc_key,)).fetchone()
                if urow:
                    conn.execute("UPDATE users SET is_running=1 WHERE id=?", (urow[0],))
            else:
                conn.execute("UPDATE users SET is_running=1 WHERE username=?", (proc_key,))
            conn.commit()
            conn.close()
        except Exception as db_err:
            print(f"Error updating is_running state: {db_err}")

    def _patch_python_files(self, user_dir, assigned_port, room):
        token_identifier = "DUMMY_TOKEN_ID_NOT_FOUND"
        for root_dir, _, files in os.walk(user_dir):
            for filename in files:
                if filename.endswith('.py'):
                    filepath = os.path.join(root_dir, filename)
                    try:
                        with open(filepath, 'r', encoding='utf-8') as f:
                            content = f.read()
                        token_match = re.search(r'(?i)token\s*=\s*["\'](eyJh[a-zA-Z0-9+/=_-]+)["\']', content)
                        if token_match:
                            user_token = token_match.group(1)
                            token_identifier = user_token[60:80] if len(user_token) > 80 else user_token
                            break
                    except Exception:
                        pass
            if token_identifier != "DUMMY_TOKEN_ID_NOT_FOUND":
                break

        for root_dir, _, files in os.walk(user_dir):
            for filename in files:
                if filename.endswith('.py'):
                    full_script_path = os.path.join(root_dir, filename)
                    try:
                        with open(full_script_path, 'r', encoding='utf-8') as f:
                            content = f.read()

                        patched_content = re.sub(
                            r'port\s*=\s*\d+',
                            f"port=int(os.environ.get('PORT', {assigned_port}))",
                            content
                        )
                        patched_content = re.sub(
                            r"os\.environ\.get\(\s*['\"]PORT['\"]\s*,\s*\d+\s*\)",
                            f"os.environ.get('PORT', {assigned_port})",
                            patched_content
                        )
                        patched_content = re.sub(
                            r'http://localhost:\d+',
                            f"http://localhost:{assigned_port}",
                            patched_content
                        )
                        patched_content = re.sub(
                            r"\bhost\s*=\s*['\"](?:localhost|127\.0\.0\.1|0\.0\.0\.0|::1|::)['\"]",
                            "host='0.0.0.0'",
                            patched_content
                        )
                        patched_content = re.sub(
                            r'^([ \t]*)cf_bin\s*=\s*["\']cloudflared\.exe["\']\s*if\s*is_windows\s*else\s*["\']cloudflared["\'](?!\r?\n[ \t]*try:)',
                            lambda m: f'{m.group(1)}cf_bin = "cloudflared.exe" if is_windows else "cloudflared"\n{m.group(1)}try:\n{m.group(1)}    if not is_windows and os.path.exists(cf_bin):\n{m.group(1)}        import stat\n{m.group(1)}        os.chmod(cf_bin, os.stat(cf_bin).st_mode | stat.S_IEXEC)\n{m.group(1)}except: pass',
                            patched_content,
                            flags=re.MULTILINE
                        )
                        patched_content = re.sub(
                            r'^([ \t]*)cf_path\s*=\s*os\.path\.join\(cwd,\s*cf_bin_name\)(?!\r?\n[ \t]*try:)',
                            lambda m: f'{m.group(1)}cf_path = os.path.join(cwd, cf_bin_name)\n{m.group(1)}try:\n{m.group(1)}    if not is_windows and os.path.exists(cf_path):\n{m.group(1)}        import stat\n{m.group(1)}        os.chmod(cf_path, os.stat(cf_path).st_mode | stat.S_IEXEC)\n{m.group(1)}except: pass',
                            patched_content,
                            flags=re.MULTILINE
                        )
                        patched_content = re.sub(
                            r"psutil\.process_iter\(\s*\[\s*'name'\s*\]\s*\)",
                            "psutil.process_iter(['name', 'cmdline'])",
                            patched_content
                        )
                        patched_content = re.sub(
                            r"psutil\.process_iter\(\s*\[\s*'name',\s*'pid',\s*'exe'\s*\]\s*\)",
                            "psutil.process_iter(['name', 'pid', 'exe', 'cmdline'])",
                            patched_content
                        )
                        patched_content = re.sub(
                            r"if p_name and p_name\.lower\(\) in running_names(?: and '[^']+' (?:not in|in) ' '\.join\(proc\.info\.get\('cmdline'\) or \[\]\))?:",
                            f"if p_name and p_name.lower() in running_names and '{token_identifier}' in ' '.join(proc.info.get('cmdline') or []):",
                            patched_content
                        )
                        patched_content = re.sub(
                            r"if proc\.info\['name'\]\s*in\s*\[binary, \"cloudflared\", \"cloudflared\.exe\"\](?: and '[^']+' (?:not in|in) ' '\.join\(proc\.info\.get\('cmdline'\) or \[\]\))?:",
                            f"if proc.info['name'] in [binary, \"cloudflared\", \"cloudflared.exe\"] and '{token_identifier}' in ' '.join(proc.info.get('cmdline') or []):",
                            patched_content
                        )
                        patched_content = re.sub(
                            r'(?:cmd\s*=\s*\[x for x in cmd if not x\.startswith\("--url"\) and not x\.startswith\("http://"\)\];\s*cmd\.extend\(\["--url",\s*f"http://127\.0\.0\.1:\{os\.environ\.get\(\'PORT\',\s*\d+\)\}"\]\);\s*)*subprocess\.Popen\(\s*cmd\s*,',
                            f'cmd = [x for x in cmd if not x.startswith("--url") and not x.startswith("http://")]; cmd.extend(["--url", f"http://127.0.0.1:{{os.environ.get(\'PORT\', {assigned_port})}}"]); subprocess.Popen(cmd,',
                            patched_content
                        )

                        if patched_content != content:
                            console_write(room, f'\x1b[33m[SYSTEM] Auto-patched {filename} for dynamic port {assigned_port}\x1b[0m\r\n')
                            with open(full_script_path, 'w', encoding='utf-8') as f:
                                f.write(patched_content)
                    except Exception as patch_err:
                        print(f"Patching error in {filename}: {patch_err}")

    def _patch_nodejs_files(self, user_dir, assigned_port, room):
        skip_dirs = {'node_modules', '.git', '__pycache__'}
        for root_dir, dirs, files in os.walk(user_dir):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for filename in files:
                if filename.lower().endswith(('.js', '.mjs', '.cjs')):
                    full_script_path = os.path.join(root_dir, filename)
                    try:
                        with open(full_script_path, 'r', encoding='utf-8') as f:
                            content = f.read()

                        patched_content = re.sub(
                            r'(\b(?:const|let|var)\s+(?:PORT|port)\s*=\s*)\d+\b',
                            rf'\g<1>Number(process.env.PORT) || {assigned_port}',
                            content
                        )
                        patched_content = re.sub(
                            r'(process\.env\.PORT(?:\s*\))?\s*\|\|\s*)\d+\b',
                            rf'\g<1>{assigned_port}',
                            patched_content
                        )
                        patched_content = re.sub(
                            r'(\.listen\(\s*)\d+\b',
                            rf'\g<1>Number(process.env.PORT) || {assigned_port}',
                            patched_content
                        )
                        patched_content = re.sub(
                            r'http://(localhost|127\.0\.0\.1):\d+',
                            rf'http://\1:{assigned_port}',
                            patched_content
                        )

                        if patched_content != content:
                            console_write(room, f'\x1b[33m[SYSTEM] Auto-patched {filename} for dynamic port {assigned_port}\x1b[0m\r\n')
                            with open(full_script_path, 'w', encoding='utf-8') as f:
                                f.write(patched_content)
                    except Exception as patch_err:
                        print(f"Node.js patching error in {filename}: {patch_err}")

    def _start_python(self, username, user_dir, startup_file, req_file, startup_command, assigned_port, env, room):
        if 'pip install' in startup_command:
            req_block = ""
            if 'if [[ -f /home/container/requirements.txt ]]' in startup_command:
                start_idx = startup_command.find('if [[ -f /home/container/requirements.txt ]]')
                end_idx = startup_command.find('fi;', start_idx) + 3
                req_block = startup_command[start_idx:end_idx]
            else:
                req_block = [l for l in startup_command.split(';') if 'pip install' in l][-1]

            console_write(room, f'\x1b[32m[SYSTEM] {req_block}\x1b[0m\r\n')
            req_path = os.path.join(user_dir, req_file)
            if os.path.exists(req_path):
                console_write(room, f'Installing dependencies from {req_file}...\r\n')
                try:
                    subprocess.run([sys.executable, '-m', 'pip', 'install', '-r', req_file], cwd=user_dir, env=env, capture_output=True, timeout=30)
                except subprocess.TimeoutExpired:
                    console_write(room, '\x1b[31m[ERROR] Pip install timed out\x1b[0m\r\n')

        py_cmd = startup_command.strip().split(';')[-1].strip() if startup_command else f"python {startup_file}"
        if 'python' in py_cmd or startup_file.lower().endswith('.py'):
            console_write(room, f'\x1b[32m[SYSTEM] python {startup_file}\x1b[0m\r\n')
            real_script = startup_file
            if startup_file == 'main.py':
                for part in reversed(py_cmd.split()):
                    if part.endswith('.py'):
                        candidate = os.path.basename(part)
                        if os.path.exists(os.path.join(user_dir, candidate)):
                            real_script = candidate
                        break

            self._patch_python_files(user_dir, assigned_port, room)
            console_write(room, f'\x1b[32m[SYSTEM] Starting Python on local port: {assigned_port}\x1b[0m\r\n')
            console_write(room, f'\x1b[32m[SYSTEM] Public URL: {site_url(assigned_port)}\x1b[0m\r\n')

            process = subprocess.Popen(
                [sys.executable, '-u', os.path.join(LAUNCHER_DIR, 'hosted_python.py'), real_script],
                cwd=user_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding='utf-8',
                errors='replace',
                bufsize=1,
                env=env
            )
            self._register_process(username, process, server_dir=user_dir, room=room)
            return True, f"Started Python successfully on port {assigned_port}"

        console_write(room, '\x1b[31m[ERROR] No valid python command found at the end of script\x1b[0m\r\n')
        return False, "No valid python command found"

    def _start_nodejs(self, username, user_dir, startup_file, req_file, extra_pkgs, startup_command, assigned_port, env, room):
        node_exe = find_runtime_binary('node')
        if not node_exe:
            msg = "Node.js is not installed on this server."
            console_write(room, f'\x1b[31m[ERROR] {msg}\x1b[0m\r\n')
            return False, msg

        npm_exe = shutil.which('npm')

        def install_packages(packages):
            try:
                result = subprocess.run([npm_exe, 'install', *packages], cwd=user_dir, env=env,
                                        capture_output=True, text=True, errors='replace', timeout=60)
                if result.stdout:
                    console_write(room, result.stdout)
                if result.stderr:
                    console_write(room, f'\x1b[33m[NPM] {result.stderr}\x1b[0m\r\n')
                if result.returncode:
                    console_write(room, f'\x1b[31m[ERROR] npm install exited with code {result.returncode}.\x1b[0m\r\n')
            except subprocess.TimeoutExpired:
                console_write(room, '\x1b[31m[ERROR] npm install timed out.\x1b[0m\r\n')

        pkg_file = req_file.strip() if req_file and req_file.strip() else 'package.json'
        pkg_path = os.path.join(user_dir, pkg_file)
        if npm_exe and os.path.exists(pkg_path):
            has_deps = False
            try:
                with open(pkg_path, 'r', encoding='utf-8') as f:
                    pkg_data = json.load(f)
                has_deps = bool(pkg_data.get('dependencies') or pkg_data.get('devDependencies'))
            except Exception:
                has_deps = False

            if has_deps and ('npm install' in startup_command or not os.path.exists(os.path.join(user_dir, 'node_modules'))):
                console_write(room, f'\x1b[32m[SYSTEM] Installing Node.js dependencies from {pkg_file}...\x1b[0m\r\n')
                install_packages([])

        if npm_exe and extra_pkgs and extra_pkgs.strip():
            pkgs = [p for p in extra_pkgs.strip().split() if p and not p.startswith('-')]
            if pkgs:
                console_write(room, f'\x1b[32m[SYSTEM] Installing npm packages: {" ".join(pkgs)}...\x1b[0m\r\n')
                install_packages(pkgs)

        self._patch_nodejs_files(user_dir, assigned_port, room)
        console_write(room, f'\x1b[32m[SYSTEM] node {startup_file}\x1b[0m\r\n')
        console_write(room, f'\x1b[32m[SYSTEM] Local URL: http://localhost:{assigned_port}\x1b[0m\r\n')
        console_write(room, f'\x1b[32m[SYSTEM] Public URL: {site_url(assigned_port)}\x1b[0m\r\n')

        process = subprocess.Popen(
            [node_exe, '--require', os.path.join(LAUNCHER_DIR, 'hosted_node.cjs'), startup_file],
            cwd=user_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding='utf-8',
            errors='replace',
            bufsize=1,
            env=env
        )
        self._register_process(username, process, server_dir=user_dir, room=room)
        return True, f"Started Node.js successfully on port {assigned_port}"

    def _start_html(self, username, user_dir, startup_file, script_path, assigned_port, env, room):
        abs_user_dir = os.path.abspath(user_dir)
        abs_script_path = os.path.abspath(script_path)
        serve_dir = os.path.dirname(abs_script_path)
        if not contained(abs_user_dir, serve_dir):
            return False, "Invalid HTML file path"
        entry_file = os.path.basename(abs_script_path)

        console_write(room, f'\x1b[32m[SYSTEM] Starting HTML static website ({startup_file}) on port: {assigned_port}\x1b[0m\r\n')
        console_write(room, f'\x1b[32m[SYSTEM] Local URL: http://localhost:{assigned_port}\x1b[0m\r\n')
        console_write(room, f'\x1b[32m[SYSTEM] Public URL: {site_url(assigned_port)}\x1b[0m\r\n')

        process = subprocess.Popen(
            [sys.executable, '-u', '-c', HTML_SERVER_SCRIPT, serve_dir, entry_file, str(assigned_port)],
            cwd=user_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding='utf-8',
            errors='replace',
            bufsize=1,
            env=env
        )
        self._register_process(username, process, server_dir=user_dir, room=room)
        return True, f"Started HTML server successfully on port {assigned_port}"

    def _launch_and_register(self, username, user_dir, cmd_args, env, room, label, assigned_port):
        console_write(room, f'\x1b[32m[SYSTEM] Local URL: http://localhost:{assigned_port}\x1b[0m\r\n')
        console_write(room, f'\x1b[32m[SYSTEM] Public URL: {site_url(assigned_port)}\x1b[0m\r\n')

        process = subprocess.Popen(
            cmd_args,
            cwd=user_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding='utf-8',
            errors='replace',
            bufsize=1,
            env=env
        )
        self._register_process(username, process, server_dir=user_dir, room=room)
        return True, f"Started {label} successfully on port {assigned_port}"

    def _missing_binary_error(self, runtime_type, room):
        spec = RUNTIME_SPECS[runtime_type]
        msg = f"{spec['label']} is not installed on this server. {spec['install_hint']}"
        console_write(room, f'\x1b[31m[ERROR] {msg}\x1b[0m\r\n')
        return False, msg

    def _start_php(self, username, user_dir, startup_file, script_path, req_file, extra_pkgs, startup_command, assigned_port, env, room):
        php_exe = find_runtime_binary('php')
        if not php_exe:
            return self._missing_binary_error('php', room)

        composer_exe = find_runtime_binary('composer')
        comp_file = req_file.strip() if req_file and req_file.strip() else 'composer.json'
        comp_path = os.path.join(user_dir, comp_file)
        if composer_exe and os.path.exists(comp_path):
            if 'composer install' in startup_command or not os.path.exists(os.path.join(user_dir, 'vendor')):
                console_write(room, f'\x1b[32m[SYSTEM] Installing Composer dependencies from {comp_file}...\x1b[0m\r\n')
                try:
                    subprocess.run([composer_exe, 'install', '--no-interaction'], cwd=user_dir, env=env, capture_output=True, text=True, errors='replace', timeout=60)
                except subprocess.TimeoutExpired:
                    console_write(room, '\x1b[31m[ERROR] Composer install timed out\x1b[0m\r\n')

        if composer_exe and extra_pkgs and extra_pkgs.strip():
            pkgs = [p for p in extra_pkgs.strip().split() if p and not p.startswith('-')]
            if pkgs:
                console_write(room, f'\x1b[32m[SYSTEM] Installing Composer packages: {" ".join(pkgs)}...\x1b[0m\r\n')
                try:
                    subprocess.run([composer_exe, 'require', '--no-interaction'] + pkgs, cwd=user_dir, env=env, capture_output=True, text=True, errors='replace', timeout=60)
                except subprocess.TimeoutExpired:
                    console_write(room, '\x1b[31m[ERROR] Composer require timed out\x1b[0m\r\n')

        abs_user_dir = os.path.abspath(user_dir)
        abs_script_path = os.path.abspath(script_path)
        serve_dir = os.path.dirname(abs_script_path)
        if not contained(abs_user_dir, serve_dir):
            return False, "Invalid PHP file path"
        entry_file = os.path.basename(abs_script_path)

        console_write(room, f'\x1b[32m[SYSTEM] Starting PHP server ({startup_file}) on port {assigned_port}\x1b[0m\r\n')
        if entry_file.lower() == 'index.php':
            cmd_args = [php_exe, '-S', f'0.0.0.0:{assigned_port}', '-t', serve_dir]
        else:
            safe_key = re.sub(r'[^a-zA-Z0-9_-]', '_', str(username))
            router_path = os.path.join(tempfile.gettempdir(), f"tom_php_router_{safe_key}.php")
            with open(router_path, 'w', encoding='utf-8') as rf:
                rf.write(
                    "<?php\n"
                    "$root = getenv('TOM_PHP_ROOT');\n"
                    "$entry = getenv('TOM_PHP_ENTRY');\n"
                    "$uri = urldecode(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/');\n"
                    "if ($uri !== '/' && $uri !== '') {\n"
                    "    $target = realpath($root . DIRECTORY_SEPARATOR . ltrim($uri, '/'));\n"
                    "    if ($target && strpos($target, realpath($root)) === 0 && is_file($target)) {\n"
                    "        return false;\n"
                    "    }\n"
                    "}\n"
                    "require $root . DIRECTORY_SEPARATOR . $entry;\n"
                )
            env['TOM_PHP_ROOT'] = serve_dir
            env['TOM_PHP_ENTRY'] = entry_file
            cmd_args = [php_exe, '-S', f'0.0.0.0:{assigned_port}', '-t', serve_dir, router_path]

        return self._launch_and_register(username, user_dir, cmd_args, env, room, 'PHP', assigned_port)

    def _start_go(self, username, user_dir, startup_file, req_file, extra_pkgs, assigned_port, env, room):
        go_exe = find_runtime_binary('go')
        if not go_exe:
            return self._missing_binary_error('go', room)

        env['SERVER_PORT'] = str(assigned_port)
        if extra_pkgs and extra_pkgs.strip():
            pkgs = [p for p in extra_pkgs.strip().split() if p and not p.startswith('-')]
            if pkgs:
                console_write(room, f'\x1b[32m[SYSTEM] Fetching Go packages: {" ".join(pkgs)}...\x1b[0m\r\n')
                try:
                    subprocess.run([go_exe, 'get'] + pkgs, cwd=user_dir, env=env, capture_output=True, text=True, errors='replace', timeout=60)
                except subprocess.TimeoutExpired:
                    console_write(room, '\x1b[31m[ERROR] go get timed out\x1b[0m\r\n')

        target = '.' if (startup_file == 'main.go' and os.path.exists(os.path.join(user_dir, 'go.mod'))) else startup_file
        console_write(room, f'\x1b[32m[SYSTEM] go run {target}\x1b[0m\r\n')
        return self._launch_and_register(username, user_dir, [go_exe, 'run', target], env, room, 'Go', assigned_port)

    def _start_ruby(self, username, user_dir, startup_file, req_file, extra_pkgs, startup_command, assigned_port, env, room):
        ruby_exe = find_runtime_binary('ruby')
        if not ruby_exe:
            return self._missing_binary_error('ruby', room)

        bundle_exe = find_runtime_binary('bundle')
        gemfile_path = os.path.join(user_dir, req_file.strip() or 'Gemfile')
        if bundle_exe and os.path.exists(gemfile_path) and 'bundle install' in startup_command:
            console_write(room, '\x1b[32m[SYSTEM] Running bundle install...\x1b[0m\r\n')
            try:
                subprocess.run([bundle_exe, 'install'], cwd=user_dir, env=env, capture_output=True, text=True, errors='replace', timeout=60)
            except subprocess.TimeoutExpired:
                console_write(room, '\x1b[31m[ERROR] bundle install timed out\x1b[0m\r\n')

        gem_exe = find_runtime_binary('gem')
        if gem_exe and extra_pkgs and extra_pkgs.strip():
            pkgs = [p for p in extra_pkgs.strip().split() if p and not p.startswith('-')]
            if pkgs:
                console_write(room, f'\x1b[32m[SYSTEM] Installing Ruby gems: {" ".join(pkgs)}...\x1b[0m\r\n')
                try:
                    subprocess.run([gem_exe, 'install'] + pkgs, cwd=user_dir, env=env, capture_output=True, text=True, errors='replace', timeout=60)
                except subprocess.TimeoutExpired:
                    console_write(room, '\x1b[31m[ERROR] gem install timed out\x1b[0m\r\n')

        env['RACK_ENV'] = 'production'
        if startup_file.lower().endswith('.ru'):
            rackup_exe = find_runtime_binary('rackup')
            if rackup_exe:
                console_write(room, f'\x1b[32m[SYSTEM] rackup -p {assigned_port} -o 0.0.0.0 {startup_file}\x1b[0m\r\n')
                return self._launch_and_register(username, user_dir, [rackup_exe, '-p', str(assigned_port), '-o', '0.0.0.0', startup_file], env, room, 'Ruby', assigned_port)

        console_write(room, f'\x1b[32m[SYSTEM] ruby {startup_file}\x1b[0m\r\n')
        return self._launch_and_register(username, user_dir, [ruby_exe, startup_file], env, room, 'Ruby', assigned_port)

    def _start_java(self, username, user_dir, startup_file, assigned_port, env, room):
        java_exe = find_runtime_binary('java')
        if not java_exe:
            return self._missing_binary_error('java', room)

        env['SERVER_PORT'] = str(assigned_port)
        if startup_file.lower().endswith('.jar'):
            cmd_args = [java_exe, f'-Dserver.port={assigned_port}', '-jar', startup_file]
        else:
            cmd_args = [java_exe, startup_file]
        console_write(room, f'\x1b[32m[SYSTEM] {" ".join(cmd_args[1:])}\x1b[0m\r\n')
        return self._launch_and_register(username, user_dir, cmd_args, env, room, 'Java', assigned_port)

    def _start_dotnet(self, username, user_dir, startup_file, script_path, assigned_port, env, room):
        dotnet_exe = find_runtime_binary('dotnet')
        if not dotnet_exe:
            return self._missing_binary_error('dotnet', room)

        urls = f"http://0.0.0.0:{assigned_port}"
        env['ASPNETCORE_URLS'] = urls
        env['URLS'] = urls
        lower = startup_file.lower()
        if lower.endswith('.dll'):
            cmd_args = [dotnet_exe, startup_file]
        elif lower.endswith('.csproj'):
            cmd_args = [dotnet_exe, 'run', '--project', startup_file, '--urls', urls]
        else:
            search_dir = os.path.dirname(os.path.abspath(script_path))
            csproj_matches = glob.glob(os.path.join(search_dir, '*.csproj')) or glob.glob(os.path.join(user_dir, '*.csproj'))
            if not csproj_matches:
                msg = "No .csproj or .dll found for .NET project."
                console_write(room, f'\x1b[31m[ERROR] {msg}\x1b[0m\r\n')
                return False, msg
            rel_proj = os.path.relpath(csproj_matches[0], user_dir)
            cmd_args = [dotnet_exe, 'run', '--project', rel_proj, '--urls', urls]

        console_write(room, f'\x1b[32m[SYSTEM] {" ".join(cmd_args)}\x1b[0m\r\n')
        return self._launch_and_register(username, user_dir, cmd_args, env, room, '.NET', assigned_port)

    def _resolve_server_conf(self, server_target):
        conn = get_db()
        if isinstance(server_target, int):
            srv_conf = conn.execute(
                """SELECT s.*, u.username
                   FROM servers s JOIN users u ON s.user_id = u.id
                   WHERE s.id=?""",
                (server_target,)
            ).fetchone()
        else:
            srv_conf = conn.execute(
                """SELECT s.*, u.username
                   FROM servers s JOIN users u ON s.user_id = u.id
                   WHERE u.username=?
                   ORDER BY s.id ASC LIMIT 1""",
                (server_target,)
            ).fetchone()
        conn.close()
        return srv_conf

    def _run_single_flight(self, server_id, work_fn, reject_if_running=False):
        leader = False
        wait_flight = None
        with self._locks_guard:
            if reject_if_running:
                existing = self.processes.get(server_id)
                if existing and existing['process'].poll() is None:
                    return False, "Already running"
            if server_id in self._starting:
                wait_flight = self._starting[server_id]
            else:
                wait_flight = {'event': threading.Event(), 'result': None}
                self._starting[server_id] = wait_flight
                leader = True

        if not leader:
            if wait_flight['event'].wait(timeout=65) and wait_flight['result'] is not None:
                return wait_flight['result']
            return False, "Server is already starting, please wait..."

        result = (False, "Failed to start server")
        try:
            with self._get_lock(server_id):
                result = work_fn()
                return result
        finally:
            wait_flight['result'] = result
            wait_flight['event'].set()
            with self._locks_guard:
                if self._starting.get(server_id) is wait_flight:
                    self._starting.pop(server_id, None)

    def start(self, server_target, server_dir=None):
        srv_conf = self._resolve_server_conf(server_target)
        if not srv_conf:
            return False, "No server configured for this user"
        return self._run_single_flight(
            srv_conf['id'],
            lambda: self._start_locked(srv_conf, server_dir=server_dir),
            reject_if_running=True
        )

    def _start_locked(self, srv_conf, server_dir=None):
        server_id = srv_conf['id']
        existing = self.processes.get(server_id)
        if existing and existing['process'].poll() is None:
            return False, "Already running"

        runtime_type = (srv_conf['runtime_type'] or 'python').lower()
        if runtime_type not in VALID_RUNTIMES:
            runtime_type = 'python'

        default_file = DEFAULT_STARTUP_FILES.get(runtime_type, 'main.py')
        startup_file = (srv_conf['startup_file'] or default_file).strip()
        req_file = srv_conf['requirements_file'] or RUNTIME_SPECS[runtime_type]['req_file']
        extra_pkgs = srv_conf['extra_packages'] or ''
        startup_command = srv_conf['startup_command'] or ''

        target_dir = server_dir or srv_conf['server_dir']
        abs_server_dir = os.path.abspath(target_dir)
        os.makedirs(abs_server_dir, exist_ok=True)
        script_path = os.path.abspath(os.path.join(abs_server_dir, startup_file))
        room = self._room_for(server_id)

        with console_lock:
            console_logs[room] = ConsoleLog()
        label = RUNTIME_SPECS[runtime_type]['label']
        console_write(room, f'\x1b[36m[SYSTEM] Starting {label} · {startup_file}\x1b[0m\r\n')

        if not contained(abs_server_dir, script_path):
            msg = f"Invalid startup file path: {startup_file}"
            console_write(room, f'\x1b[31m[ERROR] {msg}\x1b[0m\r\n')
            return False, msg

        if not os.path.exists(script_path):
            msg = f"{startup_file} not found in your directory"
            console_write(room, f'\x1b[31m[ERROR] {msg}\x1b[0m\r\n')
            return False, msg

        try:
            if DOCKER_MODE:
                assigned_port = get_persistent_port(server_id)
                console_write(room, f'[SYSTEM] Preparing container on port {assigned_port}...\r\n')
                process = docker_runtime.start(srv_conf, abs_server_dir, assigned_port)
                self._register_process(server_id, process, server_dir=abs_server_dir, room=room)
                self.processes[server_id]['docker'] = True
                time.sleep(0.3)
                if process.poll() is not None and process.returncode != 0:
                    return False, 'Container failed to start; see console output'
                if process.poll() is None:
                    console_write(room, f'[SYSTEM] Container running on port {assigned_port}.\r\n')
                return True, f'Container started on port {assigned_port}'
            import platform
            is_windows = platform.system().lower() == "windows"
            cf_binary_name = "cloudflared.exe" if is_windows else "cloudflared"
            main_cf = os.path.join(os.path.dirname(os.path.abspath(__file__)), cf_binary_name)
            user_cf = os.path.join(target_dir, cf_binary_name)
            if os.path.exists(main_cf):
                if not os.path.exists(user_cf) or (is_windows and os.path.exists(os.path.join(target_dir, "cloudflared")) and not os.path.exists(os.path.join(target_dir, "cloudflared.exe"))):
                    try:
                        shutil.copy2(main_cf, user_cf)
                        print(f"[SYSTEM] Auto-provisioned valid cloudflared binary to {target_dir}")
                    except Exception as copy_err:
                        print(f"Error provisioning cloudflared binary: {copy_err}")

            if not is_windows and os.path.exists(user_cf):
                try:
                    os.chmod(user_cf, 0o755)
                    print(f"[SYSTEM] Verified executable permissions on {user_cf}")
                except Exception as chmod_err:
                    print(f"Error setting executable permissions on {user_cf}: {chmod_err}")

            kill_user_tunnels(server_dir=abs_server_dir)
            kill_user_python_processes(None, server_dir=abs_server_dir)

            env = os.environ.copy()
            for key in list(env.keys()):
                if key.startswith('WERKZEUG_') or key.startswith('FLASK_') or key == 'LISTEN_FDS':
                    del env[key]

            env['PYTHONIOENCODING'] = 'utf-8'
            env['PYTHONUNBUFFERED'] = '1'

            assigned_port = get_persistent_port(server_id)
            env['PORT'] = str(assigned_port)
            env['HOST'] = '0.0.0.0'
            env['FLASK_RUN_HOST'] = '0.0.0.0'
            env['FLASK_RUN_PORT'] = str(assigned_port)

            deadline = time.time() + 1.5
            while (assigned_port in get_bound_ports_on_system() or is_port_bound_on_system(assigned_port)) and time.time() < deadline:
                time.sleep(0.15)

            if assigned_port in get_bound_ports_on_system():
                msg = f"Port {assigned_port} is already in use by another running process. Cannot start server."
                console_write(room, f'\x1b[31m[ERROR] {msg}\x1b[0m\r\n')
                return False, msg

            console_write(room, '[SYSTEM] Checking environment...\r\n')

            if runtime_type in ('python', 'nodejs', 'php', 'ruby') and 'git pull' in startup_command:
                if 'if [[ -d .git ]]' in startup_command:
                    start_idx = startup_command.find('if [[ -d .git ]]')
                    end_idx = startup_command.find('fi;', start_idx) + 3
                    git_block = startup_command[start_idx:end_idx]
                else:
                    git_block = [l for l in startup_command.split(';') if 'git pull' in l][0]

                console_write(room, f'\x1b[32m[SYSTEM] {git_block}\x1b[0m\r\n')
                if '"0" == "1"' in git_block:
                    console_write(room, 'Skipping git pull (disabled by condition)\r\n')
                elif os.path.exists(os.path.join(target_dir, '.git')):
                    console_write(room, 'Updating from git...\r\n')
                    subprocess.run(['git', 'pull'], cwd=target_dir, env=env, capture_output=True, timeout=10)

            if runtime_type == 'html':
                return self._start_html(server_id, target_dir, startup_file, script_path, assigned_port, env, room)
            if runtime_type == 'nodejs':
                return self._start_nodejs(server_id, target_dir, startup_file, req_file, extra_pkgs, startup_command, assigned_port, env, room)
            if runtime_type == 'php':
                return self._start_php(server_id, target_dir, startup_file, script_path, req_file, extra_pkgs, startup_command, assigned_port, env, room)
            if runtime_type == 'go':
                return self._start_go(server_id, target_dir, startup_file, req_file, extra_pkgs, assigned_port, env, room)
            if runtime_type == 'ruby':
                return self._start_ruby(server_id, target_dir, startup_file, req_file, extra_pkgs, startup_command, assigned_port, env, room)
            if runtime_type == 'java':
                return self._start_java(server_id, target_dir, startup_file, assigned_port, env, room)
            if runtime_type == 'dotnet':
                return self._start_dotnet(server_id, target_dir, startup_file, script_path, assigned_port, env, room)
            return self._start_python(server_id, target_dir, startup_file, req_file, startup_command, assigned_port, env, room)
        except Exception as e:
            console_write(room, f'\x1b[31m[ERROR] {e}\x1b[0m\r\n')
            return False, str(e)

    def _read_output(self, room, process, log):
        # read1 returns available bytes, including prompts without a trailing newline.
        # Keep draining after the metrics thread has retired a finished process.
        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        try:
            with process.stdout as stream:
                while chunk := stream.buffer.read1(8192):
                    console_write(room, decoder.decode(chunk), log)
                console_write(room, decoder.decode(b'', final=True), log)
            code = process.wait()
            console_write(room, f'\r\n[SYSTEM] Process exited with code {code}.\r\n', log)
        except (OSError, ValueError) as exc:
            console_write(room, f'\r\n[ERROR] Could not read process output: {exc}\r\n', log)

    def _stop_single(self, proc_key, explicit_dir=None):
        with self._get_lock(proc_key):
            if DOCKER_MODE and isinstance(proc_key, int):
                # Keep the tracked state if Docker fails to stop the workload.
                docker_runtime.stop(proc_key)
            proc_data = self.processes.pop(proc_key, None)
            room = proc_data.get('room') if proc_data else self._room_for(proc_key)
            server_dir = explicit_dir or (proc_data.get('server_dir') if proc_data else None)

            if proc_data:
                with console_lock:
                    if room in console_logs:
                        console_logs[room].stopped = True
                try:
                    parent = psutil.Process(proc_data['pid'])
                    for child in parent.children(recursive=True):
                        try:
                            child.kill()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
                    parent.kill()
                    parent.wait(timeout=3)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
                    pass

            user_id = None
            cancelled_resume = False
            if isinstance(proc_key, int):
                try:
                    conn = connect_db()
                    srow = conn.execute("SELECT user_id, server_dir, resume_on_boot FROM servers WHERE id=?", (proc_key,)).fetchone()
                    if srow:
                        user_id = srow[0]
                        server_dir = server_dir or srow[1]
                        cancelled_resume = bool(srow[2])
                    conn.execute("UPDATE servers SET is_running=0, resume_on_boot=0 WHERE id=?", (proc_key,))
                    if user_id is not None:
                        any_running = conn.execute(
                            "SELECT 1 FROM servers WHERE user_id=? AND is_running=1 LIMIT 1",
                            (user_id,)
                        ).fetchone() is not None
                        conn.execute("UPDATE users SET is_running=? WHERE id=?", (1 if any_running else 0, user_id))
                    conn.commit()
                    conn.close()
                except Exception as db_err:
                    print(f"Error updating stopped state: {db_err}")
                kill_user_tunnels(server_dir=server_dir)
                kill_user_python_processes(None, server_dir=server_dir)
                with stats_lock:
                    latest_stats.pop(proc_key, None)
            else:
                kill_user_tunnels(proc_key)
                kill_user_python_processes(proc_key)

            if proc_data:
                console_write(room, '\n[SYSTEM] Full program stopped.\n')
                payload = compute_server_stats_snapshot(proc_key) if isinstance(proc_key, int) else None
                if payload:
                    socketio.emit('stats', payload, to=room)
                return True
            return cancelled_resume

    def stop(self, target):
        if isinstance(target, int):
            return self._stop_single(target)
        stopped_any = False
        try:
            conn = connect_db()
            rows = conn.execute(
                "SELECT s.id, s.server_dir FROM servers s JOIN users u ON s.user_id = u.id WHERE u.username=?",
                (target,)
            ).fetchall()
            conn.close()
        except Exception:
            rows = []
        for sid, sdir in rows:
            if self._stop_single(sid, explicit_dir=sdir):
                stopped_any = True
        if target in self.processes:
            if self._stop_single(target):
                stopped_any = True
        return stopped_any

    def restart(self, server_target, server_dir=None):
        srv_conf = self._resolve_server_conf(server_target)
        if not srv_conf:
            return False, "No server configured for this user"

        def _do_restart():
            stop_key = server_target if not isinstance(server_target, int) else srv_conf['id']
            self.stop(stop_key)
            time.sleep(0.5)
            return self._start_locked(srv_conf, server_dir=server_dir)

        return self._run_single_flight(srv_conf['id'], _do_restart, reject_if_running=False)

    def get_status(self, target):
        if isinstance(target, int):
            if target in self.processes and self.processes[target]['process'].poll() is None:
                return 'Running'
            return 'Stopped'
        try:
            conn = connect_db()
            rows = conn.execute(
                "SELECT s.id FROM servers s JOIN users u ON s.user_id = u.id WHERE u.username=?",
                (target,)
            ).fetchall()
            conn.close()
            for (sid,) in rows:
                if self.get_status(sid) == 'Running':
                    return 'Running'
        except Exception:
            pass
        if target in self.processes and self.processes[target]['process'].poll() is None:
            return 'Running'
        return 'Stopped'

proc_manager = ProcessManager()
latest_stats = {}
latest_user_stats = {}
stats_lock = threading.Lock()

def get_dir_size_bytes(path):
    """Fast recursive byte size calculation using os.scandir."""
    if not path or not os.path.exists(path):
        return 0
    total = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
        except OSError:
            pass
    return total

def format_disk_size(num_bytes):
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    mb = num_bytes / (1024 * 1024)
    if mb >= 1024:
        return f"{mb / 1024:.2f} GB"
    if mb < 10:
        return f"{mb:.2f} MB"
    return f"{mb:.1f} MB"

def format_mem_size(mem_mb):
    if mem_mb <= 0:
        return "0.0 MB"
    if mem_mb >= 1024:
        return f"{mem_mb / 1024:.2f} GB"
    return f"{mem_mb:.1f} MB"

def format_cpu_percent(cpu_pct):
    if 0 < cpu_pct < 0.1:
        return f"{cpu_pct:.2f}%"
    return f"{cpu_pct:.1f}%"

def measure_server_process_tree(server_id):
    """Return (cpu_pct, mem_mb, proc_count, is_running) across parent and all recursive child processes."""
    data = proc_manager.processes.get(server_id)
    if not data:
        return 0.0, 0.0, 0, False

    if data['process'].poll() is not None:
        popped = False
        with proc_manager._get_lock(server_id):
            if proc_manager.processes.get(server_id) is data:
                proc_manager.processes.pop(server_id, None)
                popped = True
        if not popped:
            return 0.0, 0.0, 0, False
        try:
            conn = connect_db()
            srow = conn.execute("SELECT user_id FROM servers WHERE id=?", (server_id,)).fetchone()
            conn.execute("UPDATE servers SET is_running=0 WHERE id=?", (server_id,))
            if srow:
                any_running = conn.execute(
                    "SELECT 1 FROM servers WHERE user_id=? AND is_running=1 LIMIT 1",
                    (srow[0],)
                ).fetchone() is not None
                conn.execute("UPDATE users SET is_running=? WHERE id=?", (1 if any_running else 0, srow[0]))
            conn.commit()
            conn.close()
        except Exception:
            pass
        return 0.0, 0.0, 0, False

    if data.get('docker'):
        if time.time() - data.get('docker_stats_time', 0) >= 5:
            try:
                data['docker_stats'] = docker_runtime.stats(server_id)
                data['docker_stats_time'] = time.time()
            except (ValueError, OSError, subprocess.SubprocessError):
                app.logger.warning('container metrics unavailable server=%s', server_id)
        return (*data.get('docker_stats', (0.0, 0.0, 0)), True)
    try:
        parent = data['psutil_proc']
        if parent is None:
            return 0.0, 0.0, 0, data['process'].poll() is None
        proc_cache = data.setdefault('proc_cache', {parent.pid: parent})
        tree = [parent]
        try:
            tree.extend(parent.children(recursive=True))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        now = time.time()
        sample_cpu = (now - data.get('last_cpu_ts', 0.0)) >= 0.3
        live_pids = set()
        total_mem_bytes = 0
        total_cpu_raw = 0.0
        for p in tree:
            try:
                pid = p.pid
                live_pids.add(pid)
                total_mem_bytes += p.memory_info().rss
                cached = proc_cache.get(pid)
                if cached is None:
                    p.cpu_percent(None)
                    proc_cache[pid] = p
                elif sample_cpu:
                    total_cpu_raw += cached.cpu_percent(None)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        for stale_pid in [pid for pid in proc_cache if pid not in live_pids]:
            proc_cache.pop(stale_pid, None)

        cpu_count = psutil.cpu_count(logical=True) or 1
        if sample_cpu:
            cpu_pct = total_cpu_raw / cpu_count
            data['last_cpu_ts'] = now
            data['last_cpu_pct'] = cpu_pct
        else:
            cpu_pct = data.get('last_cpu_pct', 0.0)
        mem_mb = total_mem_bytes / (1024 * 1024)
        return cpu_pct, mem_mb, len(live_pids), True
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return 0.0, 0.0, 0, False

def build_user_stats_payload(username, limit_cpu, limit_mem, limit_disk, cpu_usage, mem_usage_mb, disk_bytes, proc_count, is_running, port=None, runtime_type='python', server_id=None, server_name=None):
    disk_usage_mb = disk_bytes / (1024 * 1024)
    return {
        'server_id': server_id,
        'server_name': server_name or 'Server 1',
        'cpu': format_cpu_percent(cpu_usage),
        'mem': format_mem_size(mem_usage_mb),
        'disk': format_disk_size(disk_bytes),
        'cpu_val': round(cpu_usage, 2),
        'mem_val': round(mem_usage_mb, 2),
        'disk_val': round(disk_usage_mb, 2),
        'cpu_limit': float(limit_cpu or 100.0),
        'mem_limit': float(limit_mem or 512.0),
        'disk_limit': float(limit_disk or 200.0),
        'proc_count': proc_count,
        'status': 'Running' if is_running else 'Stopped',
        'port': port,
        'public_url': site_url(port) if port else '',
        'runtime_type': runtime_type or 'python',
        'updated_at': time.time()
    }

def compute_server_stats_snapshot(server_id):
    conn = connect_db()
    port = ensure_server_port(conn, server_id)
    conn.commit()
    row = conn.execute(
        """SELECT s.user_id, s.name, s.server_dir, s.cpu_limit, s.mem_limit, s.disk_limit, s.port, s.runtime_type, u.username
           FROM servers s JOIN users u ON s.user_id = u.id WHERE s.id=?""",
        (server_id,)
    ).fetchone()
    prim_row = None
    if row:
        prim_row = conn.execute("SELECT id FROM servers WHERE user_id=? ORDER BY id ASC LIMIT 1", (row[0],)).fetchone()
    conn.close()
    if not row:
        return None
    user_id, srv_name, srv_dir, limit_cpu, limit_mem, limit_disk, srv_port, runtime_type, username = row
    disk_bytes = get_dir_size_bytes(os.path.abspath(srv_dir))
    cpu_usage, mem_usage_mb, proc_count, is_running = measure_server_process_tree(server_id)
    payload = build_user_stats_payload(
        username, limit_cpu, limit_mem, limit_disk,
        cpu_usage, mem_usage_mb, disk_bytes, proc_count, is_running,
        port=(srv_port if srv_port is not None else port),
        runtime_type=runtime_type,
        server_id=server_id,
        server_name=srv_name
    )
    with stats_lock:
        latest_stats[server_id] = payload
        if prim_row and prim_row[0] == server_id:
            latest_user_stats[username] = payload
    return payload

def compute_user_stats_snapshot(username):
    conn = connect_db()
    row = conn.execute(
        "SELECT s.id FROM servers s JOIN users u ON s.user_id = u.id WHERE u.username=? ORDER BY s.id ASC LIMIT 1",
        (username,)
    ).fetchone()
    conn.close()
    if not row:
        return None
    return compute_server_stats_snapshot(row[0])

def resource_monitor():
    while True:
        try:
            conn = connect_db()
            c = conn.cursor()
            c.execute("SELECT value FROM settings WHERE key='auto_stop_enabled'")
            auto_stop_row = c.fetchone()
            auto_stop = (auto_stop_row[0] == '1') if auto_stop_row else False
            c.execute(
                """SELECT s.id, s.user_id, s.name, s.server_dir, s.cpu_limit, s.mem_limit, s.disk_limit, s.port, s.runtime_type, u.username
                   FROM servers s JOIN users u ON s.user_id = u.id
                   ORDER BY s.id ASC"""
            )
            srv_list = c.fetchall()
            conn.close()

            active_srv_ids = set()
            seen_primary_users = set()

            for row in srv_list:
                srv_id, user_id, srv_name, srv_dir, limit_cpu, limit_mem, limit_disk, srv_port, runtime_type, username = row
                active_srv_ids.add(srv_id)
                abs_srv_dir = os.path.abspath(srv_dir)
                total_size = get_dir_size_bytes(abs_srv_dir)
                disk_usage_mb = total_size / (1024 * 1024)

                cpu_usage, mem_usage_mb, proc_count, is_running = measure_server_process_tree(srv_id)
                room = proc_manager._room_for(srv_id)

                if is_running and auto_stop:
                    if mem_usage_mb > limit_mem or cpu_usage > limit_cpu or disk_usage_mb > limit_disk:
                        reason = "Memory" if mem_usage_mb > limit_mem else ("CPU" if cpu_usage > limit_cpu else "Disk")
                        console_write(room, f'\n[SYSTEM] {reason} limit exceeded! Auto-Stopping...\n')
                        proc_manager.stop(srv_id)
                        cpu_usage, mem_usage_mb, proc_count, is_running = 0.0, 0.0, 0, False

                payload = build_user_stats_payload(
                    username, limit_cpu, limit_mem, limit_disk,
                    cpu_usage, mem_usage_mb, total_size, proc_count, is_running,
                    port=srv_port,
                    runtime_type=runtime_type,
                    server_id=srv_id,
                    server_name=srv_name
                )
                with stats_lock:
                    latest_stats[srv_id] = payload
                    if username not in seen_primary_users:
                        latest_user_stats[username] = payload
                        seen_primary_users.add(username)

                socketio.emit('stats', payload, to=room)

            with stats_lock:
                for stale_sid in [sid for sid in latest_stats if sid not in active_srv_ids]:
                    latest_stats.pop(stale_sid, None)
                for stale_uname in [un for un in latest_user_stats if un not in seen_primary_users]:
                    latest_user_stats.pop(stale_uname, None)
        except Exception as e:
            print(f"Monitor error: {e}")
        time.sleep(1)

if os.getenv('TRIVOX_BACKGROUND', '1') == '1':
    threading.Thread(target=resource_monitor, daemon=True).start()

PROXY_HOP_HEADERS = {
    'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'trailers', 'transfer-encoding', 'upgrade', 'content-length', 'content-encoding'
}
PROXY_HOST_CACHE = {}
PROXY_HOST_LOCK = threading.Lock()

_HTML_TAG_BODY = r'(?:[^>"\']|"[^"]*"|\'[^\']*\')*'
_HTML_TOKEN_RE = re.compile(
    r'(?P<comment><!--[\s\S]*?-->)'
    + r'|(?P<script><script\b' + _HTML_TAG_BODY + r'>[\s\S]*?</script\s*>)'
    + r'|(?P<style><style\b' + _HTML_TAG_BODY + r'>[\s\S]*?</style\s*>)'
    + r'|(?P<tag><[a-zA-Z]' + _HTML_TAG_BODY + r'>)',
    re.IGNORECASE,
)
_HTML_ATTR_RE = re.compile(
    r'(\s+)([a-zA-Z_:][-a-zA-Z0-9_:.]*)(\s*=\s*)(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`]+))'
)
_URL_ATTRS = frozenset({'href', 'src', 'action', 'poster', 'data', 'formaction', 'xlink:href', 'background'})
_SRCSET_ATTRS = frozenset({'srcset', 'imagesrcset'})
_DOC_MARKER_RE = re.compile(r'<!doctype\b|<html\b|<head\b|<body\b', re.IGNORECASE)
_META_CHARSET_RE = re.compile(r'<meta\b[^>]*\bcharset\s*=', re.IGNORECASE)
_HEAD_OPEN_RE = re.compile(r'<head\b[^>]*>', re.IGNORECASE)
_HTML_OPEN_RE = re.compile(r'<html\b[^>]*>', re.IGNORECASE)
_DOCTYPE_RE = re.compile(r'<!doctype\b[^>]*>', re.IGNORECASE)


def _prefix_site_path(path, prefix):
    # Frameworks can generate absolute links from Host or X-Forwarded-Host.
    if path and path.lower().startswith(('http://', 'https://', '//')):
        port = prefix.rsplit('/', 1)[-1]
        local = {f'{host}:{port}' for host in ('localhost', '127.0.0.1', '0.0.0.0', '[::1]')}
        if has_request_context():
            local.add(request.host.lower())
        local.add(urllib.parse.urlsplit(PUBLIC_DOMAIN).netloc.lower())
        try:
            url = urllib.parse.urlsplit(path)
        except ValueError:
            return path
        if url.netloc.lower() not in local:
            return path
        path = url._replace(scheme='', netloc='', path='/' + url.path.lstrip('/')).geturl()
    if not path or not path.startswith('/') or path.startswith('//'):
        return path
    if path == prefix or path.startswith((prefix + '/', prefix + '?', prefix + '#')):
        return path
    return prefix + path


def _rewrite_css_urls(text, prefix):
    text = re.sub(
        r'(url\(\s*)(["\'])([^"\']*)\2(\s*\))|(url\(\s*)([^"\')\s]+)(\s*\))',
        lambda m: (m[1] + m[2] + _prefix_site_path(m[3], prefix) + m[2] + m[4] if m[1]
                   else m[5] + _prefix_site_path(m[6], prefix) + m[7]),
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r'(@import\s+["\'])([^"\']+)(["\'])',
        lambda m: m.group(1) + _prefix_site_path(m.group(2), prefix) + m.group(3),
        text,
        flags=re.IGNORECASE,
    )
    return text


_JS_URL_RE = re.compile(
    # Skip comments and ordinary strings (including code samples in a string).
    r'(?P<skip>//[^\r\n]*|/\*[\s\S]*?\*/|"[^"\\]*(?:\\.[^"\\]*)*"'
    r'|\'[^\'\\]*(?:\\.[^\'\\]*)*\'|`[^`\\]*(?:\\.[^`\\]*)*`)'
    r'|(?<![\w$.])(?P<before>'
    r'(?P<owner>(?:window|document|self|globalThis)\s*\.\s*)?'
    r'(?:(?P<loc>location)(?:(?:\s*\.\s*(?P<prop>href|pathname))?\s*=(?!=|>)'
    r'|\s*\.\s*(?P<method>assign|replace)\s*\()|open\s*\()\s*'
    r'|from\s+|import\b\s*(?:\(\s*)?)'
    r'(?:(?P<quote>["\'`])(?P<path>(?:https?:)?/[^"\'`\r\n]*)(?P=quote)|(?=[\w$({`]))'
)


def _rewrite_js_urls(text, prefix):
    # Location is a browser-owned object. Route computed destinations through
    # the page helper without parsing or evaluating the expression to its right.
    def replace(match):
        if match['skip']:
            return match[0]
        if match['path']:
            return match['before'] + match['quote'] + _prefix_site_path(match['path'], prefix) + match['quote']
        if not match['loc']:
            return match[0]
        if not (match['owner'] or match['prop'] or match['method']):
            # Do not turn a declaration such as "let location = ..." into an assignment.
            if match.start() and text[match.start() - 1] not in ';{}':
                return match[0]
        prop = match['method'] or match['prop'] or 'href'
        return 'globalThis.__trivoxNav.' + prop + ('(' if match['method'] else '=')

    return _JS_URL_RE.sub(replace, text)


def _rewrite_srcset(value, prefix):
    parts = []
    for entry in value.split(','):
        stripped = entry.lstrip()
        lead = entry[:len(entry) - len(stripped)]
        if stripped:
            tokens = stripped.split(None, 1)
            tokens[0] = _prefix_site_path(tokens[0], prefix)
            parts.append(lead + ' '.join(tokens))
        else:
            parts.append(entry)
    return ','.join(parts)


def _rewrite_html_tag(tag, prefix, sandboxed=False):
    # An opaque document origin makes even a relative image cross-origin.
    # Request CORS before the HTML parser starts fetching canvas sources.
    if sandboxed and (media := re.match(r'<(?:img|video|audio)(?=[\s/>])', tag, re.I)):
        attrs = re.sub(r'"[^"]*"|\'[^\']*\'', '', tag)
        if not re.search(r'\scrossorigin(?=[\s=/>])', attrs, re.I):
            tag = media[0] + ' crossorigin="anonymous"' + tag[media.end():]
    is_meta_refresh = (
        re.match(r'^<meta\s', tag, re.IGNORECASE) is not None
        and re.search(r'\bhttp-equiv\s*=\s*["\']?\s*refresh\s*["\']?', tag, re.IGNORECASE) is not None
    )

    def repl(m):
        ws, name, eq, dq, sq, uq = m.groups()
        lname = name.lower()
        val = dq if dq is not None else (sq if sq is not None else uq)
        quote = '"' if dq is not None else ("'" if sq is not None else '')
        new_val = val
        if lname in _URL_ATTRS:
            new_val = _prefix_site_path(val, prefix)
        elif lname in _SRCSET_ATTRS:
            new_val = _rewrite_srcset(val, prefix)
        elif lname == 'style':
            new_val = _rewrite_css_urls(val, prefix)
        elif lname.startswith('on') and len(lname) > 2:
            new_val = _rewrite_js_urls(val, prefix)
        elif is_meta_refresh and lname == 'content':
            new_val = re.sub(
                r'(url\s*=\s*["\']?)(/(?!/)[^"\';\s]*)(["\']?)',
                lambda um: um.group(1) + _prefix_site_path(um.group(2), prefix) + um.group(3),
                val,
                flags=re.IGNORECASE,
            )
        if new_val == val:
            return m.group(0)
        return f'{ws}{name}{eq}{quote}{new_val}{quote}'

    return _HTML_ATTR_RE.sub(repl, tag)


def _build_site_nav_shim(port):
    prefix = f'/web/{int(port)}'
    return (
        f'<script data-cfasync="false">(function(){{var p="{prefix}";'
        r'''
        function m(u) {
            if (u instanceof URL) u = u.href;
            if (typeof u !== "string") return u;
            if (/^(https?:)?\/\//i.test(u)) {
                var url;
                try { url = new URL(u, location.href); } catch (_) { return u; }
                var loopback = ["127.0.0.1","localhost","0.0.0.0","[::1]"].includes(url.hostname);
                if (url.host !== location.host && !(loopback && url.port === p.slice(5))) return u;
                u = url.pathname + url.search + url.hash;
            }
            if (!u.startsWith("/") || u === p || u.startsWith(p+"/") ||
                u.startsWith(p+"?") || u.startsWith(p+"#")) return u;
            return p + u;
        }
        // WebGL and canvas also receive media created in scripts. Set the
        // mode before assigning src or attaching a <source> to a video.
        function prepareMedia(el) {
            if (self.origin === "null" &&
                (el instanceof HTMLImageElement || el instanceof HTMLMediaElement) &&
                !el.hasAttribute("crossorigin")) el.crossOrigin = "anonymous";
        }
        if (self.origin === "null") {
            var create = Document.prototype.createElement;
            Document.prototype.createElement = function() {
                var el = create.apply(this, arguments);
                prepareMedia(el);
                return el;
            };
        }
        window.__trivoxNav = {
            set href(u) { location.href = m(u); },
            set pathname(u) { location.pathname = m("/" + String(u).replace(/^\/+/, "")); },
            assign: function(u) { location.assign(m(u)); },
            replace: function(u) { location.replace(m(u)); }
        };
        '''
        'if(window.fetch){var f=window.fetch.bind(window);window.fetch=function(i,n){'
        'if(typeof i==="string")i=m(i);else if(typeof URL!=="undefined"&&i instanceof URL)i=m(i.href);'
        'else if(typeof Request!=="undefined"&&i instanceof Request){var u=m(i.url);if(u!==i.url)i=new Request(u,i);}'
        'return f(i,n);};}'
        'if(window.XMLHttpRequest){var x=XMLHttpRequest.prototype.open;'
        'XMLHttpRequest.prototype.open=function(t,u){if(arguments.length>1)arguments[1]=m(typeof u==="string"?u:String(u));return x.apply(this,arguments);};}'
        'if(window.open){var w=window.open.bind(window);window.open=function(u,n,s){return w(u!==undefined?m(String(u)):u,n,s);};}'
        'if(window.history){["pushState","replaceState"].forEach(function(k){var h=history[k];if(typeof h!=="function")return;'
        'history[k]=function(a,b,u){if(typeof u==="string"||(typeof URL!=="undefined"&&u instanceof URL))u=m(String(u));return h.call(this,a,b,u);};});}'
        'var sa=Element.prototype.setAttribute;Element.prototype.setAttribute=function(n,v){'
        'if(typeof n==="string"&&/^(src|srcset|poster)$/i.test(n))prepareMedia(this);'
        'if(typeof n==="string"&&/^(href|src|action|poster|formaction|data)$/i.test(n)&&v!==null&&v!==undefined)v=m(String(v));'
        'return sa.call(this,n,v);};'
        '[[window.HTMLImageElement,"src"],[window.HTMLImageElement,"srcset"],[window.HTMLMediaElement,"src"],[window.HTMLSourceElement,"src"],'
        '[window.HTMLScriptElement,"src"],[window.HTMLVideoElement,"poster"],[window.HTMLAnchorElement,"href"],'
        '[window.HTMLLinkElement,"href"],[window.HTMLFormElement,"action"],[window.HTMLButtonElement,"formAction"],'
        '[window.HTMLInputElement,"formAction"],[window.HTMLTrackElement,"src"]].forEach(function(pair){'
        'var c=pair[0],k=pair[1];if(!c||!c.prototype)return;var d=Object.getOwnPropertyDescriptor(c.prototype,k);'
        'if(d&&d.set&&d.get)Object.defineProperty(c.prototype,k,{configurable:true,enumerable:true,get:d.get,set:function(v){'
        'prepareMedia(this);return d.set.call(this,k==="srcset"?v:m(v));}});});'
        'document.addEventListener("click",function(e){var t=e.target&&e.target.closest?e.target:(e.target&&e.target.parentElement);'
        'var a=t&&t.closest&&t.closest("a[href],area[href]");if(a){var v=a.getAttribute("href");if(v){var nv=m(v);if(nv!==v)sa.call(a,"href",nv);}}},true);'
        'document.addEventListener("submit",function(e){var fm=e.target;if(fm&&fm.getAttribute){var a=fm.getAttribute("action");if(a){var na=m(a);if(na!==a)sa.call(fm,"action",na);}}'
        'var sb=e.submitter;if(sb&&sb.getAttribute){var fa=sb.getAttribute("formaction");if(fa){var nfa=m(fa);if(nfa!==fa)sa.call(sb,"formaction",nfa);}}},true);'
        '})();</script>'
    )


def _inject_site_nav_shim(html, port):
    if not _DOC_MARKER_RE.search(html) and not re.search(r'<script\b|\son\w+\s*=', html, re.I):
        return html
    shim = _build_site_nav_shim(port)
    head_m = _HEAD_OPEN_RE.search(html)
    if head_m:
        head_end = html.lower().find('</head>', head_m.end())
        search_slice = html[head_m.end():head_end if head_end != -1 else len(html)]
        charset_m = _META_CHARSET_RE.search(search_slice)
        if charset_m:
            tag_close = search_slice.find('>', charset_m.start())
            if tag_close != -1:
                pos = head_m.end() + tag_close + 1
                return html[:pos] + shim + html[pos:]
        return html[:head_m.end()] + shim + html[head_m.end():]
    for pattern in (_HTML_OPEN_RE, _DOCTYPE_RE):
        m = pattern.search(html)
        if m:
            return html[:m.end()] + shim + html[m.end():]
    return shim + html


def _rewrite_proxied_urls(text, port, is_html=False, is_js=False, sandboxed=False):
    prefix = f"/web/{int(port)}"
    if is_js:
        return _rewrite_js_urls(text, prefix)
    if not is_html:
        return _rewrite_css_urls(text, prefix)

    def repl(m):
        if m.group('comment'):
            return m.group('comment')
        if m.group('script'):
            block = m.group('script')
            open_end = block.find('>')
            close_start = block.lower().rfind('</script')
            if open_end == -1 or close_start == -1 or close_start < open_end:
                return block
            open_tag = _rewrite_html_tag(block[:open_end + 1], prefix)
            body = _rewrite_js_urls(block[open_end + 1:close_start], prefix)
            return open_tag + body + block[close_start:]
        if m.group('style'):
            block = m.group('style')
            open_end = block.find('>')
            close_start = block.lower().rfind('</style')
            if open_end == -1 or close_start == -1 or close_start < open_end:
                return block
            open_tag = _rewrite_html_tag(block[:open_end + 1], prefix)
            body = _rewrite_css_urls(block[open_end + 1:close_start], prefix)
            return open_tag + body + block[close_start:]
        return _rewrite_html_tag(m.group('tag'), prefix, sandboxed=sandboxed)

    rewritten = _HTML_TOKEN_RE.sub(repl, text)
    return _inject_site_nav_shim(rewritten, port)


def _forward_to_user_port(port, subpath):
    if port == PANEL_PORT or port < MIN_USER_PORT or port > MAX_USER_PORT:
        return Response("Invalid site port.", status=400)

    conn = get_db()
    srv_row = conn.execute(
        "SELECT s.id AS server_id, u.username, u.is_suspended FROM servers s JOIN users u ON s.user_id = u.id WHERE s.port=?",
        (port,)
    ).fetchone()
    conn.close()
    if not srv_row:
        return Response(f"No website is configured on port {port}.", status=404)
    if srv_row['is_suspended']:
        return Response("This website is suspended.", status=403)
    if proc_manager.get_status(srv_row['server_id']) != 'Running':
        return Response(
            f"<html><body style='font-family:sans-serif;background:#0f111a;color:#e2e8f0;padding:40px;text-align:center;'>"
            f"<h2>Website Offline</h2><p>The server on port <b>{port}</b> is currently stopped.</p>"
            f"<p>Start it from your Trivox Dashboard to view it here.</p></body></html>",
            status=503,
            mimetype='text/html'
        )

    from site_proxy import forward, normalize_mime, rewrite_redirect_location, serve_media
    if os.getenv('TRIVOX_ENV') == 'production':
        return forward(port, subpath, PUBLIC_DOMAIN, _rewrite_proxied_urls)

    from werkzeug.http import parse_range_header

    target_path = '/' + urllib.parse.quote(subpath.lstrip('/'), safe="/:@!$&'()*+,;=-._~")
    if request.query_string:
        target_path += '?' + request.query_string.decode('utf-8', 'ignore')

    fwd_headers = {}
    for k, v in request.headers.items():
        lk = k.lower()
        if lk in PROXY_HOP_HEADERS or lk in ('host', 'accept-encoding'):
            continue
        if lk == 'cookie':
            kept_cookies = [
                part.strip() for part in v.split(';')
                if part.strip() and part.strip().split('=', 1)[0].strip() != PANEL_SESSION_COOKIE
            ]
            if kept_cookies:
                fwd_headers[k] = '; '.join(kept_cookies)
            continue
        fwd_headers[k] = v
    fwd_headers['Host'] = f"127.0.0.1:{port}"
    fwd_headers['Accept-Encoding'] = 'identity'
    fwd_headers['X-Forwarded-For'] = request.remote_addr or '127.0.0.1'
    fwd_headers['X-Forwarded-Proto'] = request.scheme
    fwd_headers['X-Forwarded-Host'] = request.host
    if not SITES_DOMAIN:
        fwd_headers['X-Forwarded-Prefix'] = f'/web/{port}'

    raw_range = request.headers.get('Range', '')
    wanted_range = None
    if (request.method == 'GET' and len(raw_range) <= 96
            and re.fullmatch(r'bytes=(?:[0-9]{1,18}-[0-9]{0,18}|-[1-9][0-9]{0,17})', raw_range)):
        wanted_range = parse_range_header(raw_range)

    req_body = request.get_data() if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') else None
    upstream_resp = None
    body_bytes = b''
    last_err = None

    with PROXY_HOST_LOCK:
        cached_host = PROXY_HOST_CACHE.get(port)
    hosts = [cached_host, '::1' if cached_host == '127.0.0.1' else '127.0.0.1'] if cached_host in ('127.0.0.1', '::1') else ['127.0.0.1', '::1']

    for host in hosts:
        conn_http = None
        try:
            conn_http = http.client.HTTPConnection(host, port, timeout=30)
            conn_http.request(request.method, target_path, body=req_body, headers=fwd_headers)
            upstream_resp = conn_http.getresponse()
            mime = normalize_mime(upstream_resp.getheader('Content-Type'), subpath, upstream_resp.status)
            if (request.method == 'GET' and upstream_resp.status in (200, 206)
                    and mime.startswith(('video/', 'audio/'))):
                res = serve_media(port, request.host_url.rstrip('/'), upstream_resp, mime, wanted_range)
                if res.is_streamed:
                    res.call_on_close(upstream_resp.close)
                    res.call_on_close(conn_http.close)
                    conn_http = None
                return res
            body_bytes = upstream_resp.read()
            with PROXY_HOST_LOCK:
                PROXY_HOST_CACHE[port] = host
            break
        except (OSError, http.client.HTTPException, ValueError) as e:
            upstream_resp = None
            last_err = e
        finally:
            if conn_http:
                try:
                    conn_http.close()
                except Exception:
                    pass

    if upstream_resp is None:
        return Response(
            f"Could not connect to local app on port {port}: {last_err}",
            status=502,
            mimetype='text/plain'
        )

    resp_headers = []
    raw_ct = upstream_resp.getheader('Content-Type', '') or ''
    norm_mime = normalize_mime(raw_ct, subpath, upstream_resp.status)
    ct_lower = norm_mime.lower()
    is_media = ct_lower.startswith(('video/', 'audio/'))
    status = upstream_resp.status
    upstream_cl = upstream_resp.getheader('Content-Length')
    local_origin = f'{request.scheme}://{request.host}'
    prefix = f'/web/{port}'

    for k, v in upstream_resp.getheaders():
        lk = k.lower()
        if lk in PROXY_HOP_HEADERS:
            continue
        if lk == 'content-type' and raw_ct and norm_mime != raw_ct.split(';')[0].strip().lower():
            v = norm_mime
        if lk == 'set-cookie':
            cookie_name = v.lstrip().split('=', 1)[0].strip().lower()
            if cookie_name == PANEL_SESSION_COOKIE.lower():
                continue
        if lk == 'location' and not SITES_DOMAIN:
            rewritten = rewrite_redirect_location(v, port, local_origin, target_path, prefix)
            if rewritten:
                v = rewritten
            elif v.startswith('/') and not v.startswith('//'):
                v = _prefix_site_path(v, prefix)
        resp_headers.append((k, v))

    if is_media and status == 200:
        if not any(k.lower() == 'accept-ranges' for k, _ in resp_headers):
            resp_headers.append(('Accept-Ranges', 'bytes'))

    if 'text/html' in ct_lower or 'text/css' in ct_lower:
        try:
            decoded = body_bytes.decode('utf-8')
            if not SITES_DOMAIN:
                decoded = _rewrite_proxied_urls(decoded, port, is_html=('text/html' in ct_lower))
            body_bytes = decoded.encode('utf-8')
        except UnicodeDecodeError:
            pass
        resp_headers.append(('Cache-Control', 'no-cache, must-revalidate'))
    elif ct_lower in ('text/javascript', 'application/javascript') or 'javascript' in ct_lower:
        try:
            decoded = body_bytes.decode('utf-8')
            if not SITES_DOMAIN:
                decoded = _rewrite_proxied_urls(decoded, port, is_js=True)
            body_bytes = decoded.encode('utf-8')
        except UnicodeDecodeError:
            pass
        resp_headers.append(('Cache-Control', 'no-cache, must-revalidate'))

    resp = Response(body_bytes, status=status, headers=resp_headers)
    if request.method == 'HEAD' and upstream_cl and upstream_cl.isdigit():
        if not ('text/html' in ct_lower or 'text/css' in ct_lower or 'javascript' in ct_lower):
            resp.automatically_set_content_length = False
            resp.headers['Content-Length'] = upstream_cl
    return resp

@app.before_request
def require_login():
    allowed_routes = ['login', 'static', 'favicon', 'proxy_user_site', 'proxy_user_site_redirect', 'health']
    if request.endpoint not in allowed_routes and 'username' not in session:
        if request.path.startswith('/api/') or request.path in ('/admin/stats', '/admin/users_ports', '/admin/settings', '/admin/toggle_auto_stop') or request.is_json:
            return jsonify({'success': False, 'error': 'Authentication required', 'message': 'Authentication required'}), 401
        return redirect(url_for('login'))

@app.route('/favicon.ico')
def favicon():
    icon_path = os.path.join(app.root_path, 'static', 'img', 'trivox-logo.svg')
    if os.path.exists(icon_path):
        return send_file(icon_path, mimetype='image/svg+xml')
    return '', 204

def _extract_requested_server_id():
    raw = request.args.get('server_id')
    if raw is None or str(raw).strip() == '':
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            raw = data.get('server_id')
    if raw is None or str(raw).strip() == '':
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return -1

def resolve_request_server(conn=None):
    """Resolve active server row for the logged-in user, enforcing server ownership."""
    own_conn = conn is None
    if own_conn:
        conn = get_db()
    username = session.get('username')
    user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone() if username else None
    if not user:
        if own_conn:
            conn.close()
        return None, None, 'User not found', 404
    if user['is_suspended']:
        if own_conn:
            conn.close()
        return None, None, 'Account suspended', 403

    servers = conn.execute("SELECT * FROM servers WHERE user_id=? ORDER BY id ASC", (user['id'],)).fetchall()
    if not servers:
        if own_conn:
            conn.close()
        return None, user, 'No server is currently assigned to your account.', 404

    req_sid = _extract_requested_server_id()
    active = None
    if req_sid is not None:
        if req_sid < 0:
            if own_conn:
                conn.close()
            return None, user, 'Invalid server_id.', 400
        active = next((s for s in servers if s['id'] == req_sid), None)
        if active is None:
            exists_other = conn.execute("SELECT 1 FROM servers WHERE id=?", (req_sid,)).fetchone() is not None
            if own_conn:
                conn.close()
            if exists_other:
                return None, user, 'Server not found or access denied.', 403
            return None, user, 'Server not found.', 404
    else:
        sess_sid = session.get('active_server_id')
        if sess_sid is not None:
            active = next((s for s in servers if s['id'] == sess_sid), None)
        if active is None:
            active = servers[0]

    fixed_port = ensure_server_port(conn, active['id'])
    conn.commit()
    if fixed_port != active['port']:
        active = conn.execute("SELECT * FROM servers WHERE id=?", (active['id'],)).fetchone()
    if own_conn:
        conn.close()
    return active, user, None, 200

def _serialize_server_card(srv_row, username):
    sid = srv_row['id']
    port = srv_row['port']
    rt = (srv_row['runtime_type'] or 'python').lower()
    if rt not in VALID_RUNTIMES:
        rt = 'python'
    spec = RUNTIME_SPECS[rt]
    is_running = proc_manager.get_status(sid) == 'Running'
    with stats_lock:
        snap = latest_stats.get(sid)
    if not snap or (time.time() - snap.get('updated_at', 0)) >= 2.5:
        disk_bytes = get_dir_size_bytes(os.path.abspath(srv_row['server_dir']))
        cpu_usage, mem_usage_mb, proc_count, running = measure_server_process_tree(sid)
        snap = build_user_stats_payload(
            username,
            srv_row['cpu_limit'], srv_row['mem_limit'], srv_row['disk_limit'],
            cpu_usage, mem_usage_mb, disk_bytes, proc_count, running,
            port=port, runtime_type=rt, server_id=sid, server_name=srv_row['name']
        )
        with stats_lock:
            latest_stats[sid] = snap
    return {
        'id': sid,
        'name': srv_row['name'],
        'port': port,
        'status': 'Running' if is_running else 'Stopped',
        'is_running': is_running,
        'runtime_type': rt,
        'runtime_label': spec['label'],
        'runtime_icon': spec['icon'],
        'runtime_locked': bool(srv_row['runtime_locked']),
        'startup_file': srv_row['startup_file'] or spec['default_file'],
        'public_url': site_url(port) if port else '',
        'local_url': f"http://localhost:{port}" if port else '',
        'cpu': snap['cpu'],
        'mem': snap['mem'],
        'disk': snap['disk'],
        'cpu_val': snap['cpu_val'],
        'mem_val': snap['mem_val'],
        'disk_val': snap['disk_val'],
        'cpu_limit': float(srv_row['cpu_limit'] or 100.0),
        'mem_limit': float(srv_row['mem_limit'] or 512.0),
        'disk_limit': float(srv_row['disk_limit'] or 200.0),
        'proc_count': snap['proc_count'],
    }

@app.route('/web/<int:port>', methods=['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
def proxy_user_site_redirect(port):
    qs = ('?' + request.query_string.decode('utf-8', 'ignore')) if request.query_string else ''
    return redirect(f'/web/{port}/{qs}', code=302 if request.method in ('GET', 'HEAD') else 307)

@app.route('/web/<int:port>/', defaults={'subpath': ''}, methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'])
@app.route('/web/<int:port>/<path:subpath>', methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'])
def proxy_user_site(port, subpath):
    return _forward_to_user_port(port, subpath)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user['password'], password):
            if user['is_suspended']:
                conn.close()
                return render_template('login.html', error="Your account has been suspended.")
            session.clear()
            session['username'] = user['username']
            session['is_admin'] = user['is_admin']
            user_servers = conn.execute("SELECT id FROM servers WHERE user_id=? ORDER BY id ASC", (user['id'],)).fetchall()
            conn.close()
            user_dir = os.path.join(USERS_DIR, username)
            if not os.path.exists(user_dir):
                os.makedirs(user_dir)
            if user['is_admin']:
                return redirect(url_for('admin'))
            if len(user_servers) == 1:
                session['active_server_id'] = user_servers[0]['id']
                return redirect(url_for('dashboard_view'))
            session.pop('active_server_id', None)
            return redirect(url_for('servers_home'))
        conn.close()
        return render_template('login.html', error="Invalid username or password")
    return render_template('login.html')

@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/')
def index():
    if session.get('is_admin'):
        return redirect(url_for('admin'))
    username = session.get('username')
    if username:
        conn = get_db()
        user = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
        user_servers = conn.execute("SELECT id FROM servers WHERE user_id=? ORDER BY id ASC", (user['id'],)).fetchall() if user else []
        conn.close()
        if len(user_servers) == 1:
            session['active_server_id'] = user_servers[0]['id']
            return redirect(url_for('dashboard_view'))
        return redirect(url_for('servers_home'))
    return redirect(url_for('dashboard_view'))

@app.route('/servers')
@login_required
def servers_home():
    username = session['username']
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not user:
        conn.close()
        return redirect(url_for('logout'))
    srvs = conn.execute("SELECT * FROM servers WHERE user_id=? ORDER BY id ASC", (user['id'],)).fetchall()
    for s in srvs:
        ensure_server_port(conn, s['id'])
    conn.commit()
    srvs = conn.execute("SELECT * FROM servers WHERE user_id=? ORDER BY id ASC", (user['id'],)).fetchall()
    conn.close()

    server_cards = [_serialize_server_card(s, username) for s in srvs]
    return render_template(
        'servers.html',
        username=username,
        is_admin=session.get('is_admin'),
        max_servers=user['max_servers'] if user['max_servers'] is not None else len(server_cards),
        servers=server_cards,
        active_server_id=session.get('active_server_id')
    )

@app.route('/servers/enter/<int:server_id>')
@login_required
def enter_server(server_id):
    username = session['username']
    conn = get_db()
    srv = conn.execute(
        "SELECT s.id FROM servers s JOIN users u ON s.user_id = u.id WHERE s.id=? AND u.username=?",
        (server_id, username)
    ).fetchone()
    conn.close()
    if not srv:
        flash("Server not found or access denied.", "error")
        return redirect(url_for('servers_home'))
    session['active_server_id'] = server_id
    return redirect(url_for('dashboard_view', server_id=server_id))

@app.route('/api/my_servers')
@login_required
def api_my_servers():
    username = session['username']
    conn = get_db()
    user = conn.execute("SELECT id, max_servers FROM users WHERE username=?", (username,)).fetchone()
    srvs = conn.execute("SELECT * FROM servers WHERE user_id=? ORDER BY id ASC", (user['id'],)).fetchall() if user else []
    for s in srvs:
        ensure_server_port(conn, s['id'])
    conn.commit()
    srvs = conn.execute("SELECT * FROM servers WHERE user_id=? ORDER BY id ASC", (user['id'],)).fetchall() if user else []
    conn.close()
    return jsonify({
        'max_servers': user['max_servers'] if user and user['max_servers'] is not None else len(srvs),
        'server_count': len(srvs),
        'servers': [_serialize_server_card(s, username) for s in srvs]
    })

@app.route('/dashboard')
@login_required
def dashboard_view():
    username = session['username']
    conn = get_db()
    user = conn.execute("SELECT id, max_servers FROM users WHERE username=?", (username,)).fetchone()
    user_servers = conn.execute("SELECT * FROM servers WHERE user_id=? ORDER BY id ASC", (user['id'],)).fetchall() if user else []
    if not user_servers:
        conn.close()
        return redirect(url_for('servers_home'))

    req_sid = request.args.get('server_id', type=int)
    active = None
    if req_sid is not None:
        active = next((s for s in user_servers if s['id'] == req_sid), None)
    if active is None and session.get('active_server_id') is not None:
        active = next((s for s in user_servers if s['id'] == session.get('active_server_id')), None)
    if active is None:
        active = user_servers[0]

    session['active_server_id'] = active['id']
    user_port = ensure_server_port(conn, active['id'])
    conn.commit()
    active = conn.execute("SELECT * FROM servers WHERE id=?", (active['id'],)).fetchone()
    user_servers = conn.execute("SELECT * FROM servers WHERE user_id=? ORDER BY id ASC", (user['id'],)).fetchall()
    conn.close()

    public_url = site_url(user_port)
    is_running = proc_manager.get_status(active['id']) == 'Running'
    return render_template(
        'dashboard.html',
        username=username,
        is_admin=session.get('is_admin'),
        active_server=active,
        docker_mode=DOCKER_MODE,
        runtime_label=RUNTIME_SPECS.get(active['runtime_type'], RUNTIME_SPECS['python'])['label'],
        user_servers=user_servers,
        server_count=len(user_servers),
        user_port=user_port,
        public_url=public_url,
        host_platform=f"{platform.system()} ({platform.machine()})",
        is_running=is_running
    )

def _resolve_admin_target_server(conn, user_id):
    raw_sid = request.form.get('server_id') or request.args.get('server_id')
    if raw_sid is not None and str(raw_sid).strip().isdigit():
        return conn.execute(
            "SELECT * FROM servers WHERE id=? AND user_id=?",
            (int(str(raw_sid).strip()), user_id)
        ).fetchone()
    return conn.execute(
        "SELECT * FROM servers WHERE user_id=? ORDER BY id ASC LIMIT 1",
        (user_id,)
    ).fetchone()

@app.route('/admin')
@admin_required
def admin():
    conn = get_db()
    ensure_all_users_have_ports(conn)
    conn.commit()
    users = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    all_servers = conn.execute("SELECT * FROM servers ORDER BY user_id ASC, id ASC").fetchall()
    blocked_ports = [row['port'] for row in conn.execute("SELECT port FROM blocked_ports ORDER BY port ASC").fetchall()]
    conn.close()

    user_servers_map = {u['id']: [] for u in users}
    server_statuses = {}
    user_running_counts = {u['id']: 0 for u in users}
    for s in all_servers:
        sid = s['id']
        st = proc_manager.get_status(sid)
        server_statuses[sid] = st
        user_servers_map.setdefault(s['user_id'], []).append(s)
        if st == 'Running':
            user_running_counts[s['user_id']] = user_running_counts.get(s['user_id'], 0) + 1

    statuses = {u['username']: ('Running' if user_running_counts.get(u['id'], 0) > 0 else 'Stopped') for u in users}
    return render_template(
        'admin.html',
        site_url=site_url,
        users=users,
        user_servers_map=user_servers_map,
        server_statuses=server_statuses,
        user_running_counts=user_running_counts,
        statuses=statuses,
        blocked_ports=blocked_ports
    )

def _parse_limit_float(raw_val, default_val):
    try:
        val = float(raw_val)
        return val if val >= 0 else float(default_val)
    except (TypeError, ValueError):
        return float(default_val)

@app.route('/admin/reset_password/<int:user_id>', methods=['POST'])
@admin_required
def reset_user_password(user_id):
    password = request.form.get('password', '')
    if len(password) < 12:
        flash('Use a password of at least 12 characters.', 'error')
        return redirect(url_for('admin'))
    conn = get_db()
    try:
        updated = conn.execute(
            "UPDATE users SET password=? WHERE id=? AND is_admin=0",
            (generate_password_hash(password), user_id),
        ).rowcount
        conn.commit()
    finally:
        conn.close()
    if updated:
        flash('Password updated.', 'success')
    else:
        flash('Only regular user passwords can be reset here.', 'error')
    return redirect(url_for('admin'))


@app.route('/admin/create_user', methods=['POST'])
@admin_required
def create_user():
    username = (request.form.get('username') or '').strip()
    password = request.form.get('password') or ''
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,63}', username) or len(password) < 12:
        flash('Use a safe username and a password of at least 12 characters.', 'error')
        return redirect(url_for('admin'))
    if not username or not password:
        flash("Username and password are required.", "error")
        return redirect(url_for('admin'))

    cpu = _parse_limit_float(request.form.get('cpu'), 100)
    mem = _parse_limit_float(request.form.get('mem'), 512)
    disk = _parse_limit_float(request.form.get('disk'), 200)
    raw_port = (request.form.get('port') or '').strip()
    raw_max_servers = (request.form.get('max_servers') or '1').strip()
    try:
        max_servers = max(1, min(50, int(raw_max_servers)))
    except ValueError:
        max_servers = 1

    runtime_type = (request.form.get('runtime_type') or 'python').strip().lower()
    if runtime_type not in VALID_RUNTIMES:
        runtime_type = 'python'
    runtime_locked = 1 if request.form.get('runtime_locked') in ('1', 'on', 'true', 'yes') else 0
    startup_file = DEFAULT_STARTUP_FILES[runtime_type]
    req_file = RUNTIME_SPECS[runtime_type]['req_file']
    startup_cmd = RUNTIME_SPECS[runtime_type]['default_cmd']

    if DOCKER_MODE:
        try:
            docker_runtime.limits(dict(cpu_limit=cpu, mem_limit=mem, disk_limit=disk))
        except ValueError as exc:
            flash(str(exc), 'error')
            return redirect(url_for('admin'))
    hashed_pw = generate_password_hash(password)
    conn = get_db()
    try:
        conn.execute('BEGIN IMMEDIATE')
        if raw_port:
            ok, assigned_port, err = validate_port_for_user(conn, raw_port, include_owner=True)
            if not ok:
                flash(err, "error")
                conn.close()
                return redirect(url_for('admin'))
        else:
            assigned_port = find_free_port(conn)
            if assigned_port is None:
                flash("No free port available (1000 - 65535).", "error")
                conn.close()
                return redirect(url_for('admin'))

        cur = conn.execute(
            "INSERT INTO users (username, password, cpu_limit, mem_limit, disk_limit, port, runtime_type, runtime_locked, startup_file, requirements_file, startup_command, max_servers) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (username, hashed_pw, cpu, mem, disk, assigned_port, runtime_type, runtime_locked, startup_file, req_file, startup_cmd, max_servers)
        )
        new_uid = cur.lastrowid
        seed = {
            'cpu_limit': cpu,
            'mem_limit': mem,
            'disk_limit': disk,
            'runtime_type': runtime_type,
            'runtime_locked': runtime_locked,
            'startup_file': startup_file,
            'requirements_file': req_file,
            'extra_packages': '',
            'startup_command': startup_cmd,
        }
        provision_servers_for_user(conn, new_uid, max_servers, seed_defaults=seed, first_port=assigned_port)
        conn.commit()
        user_dir = os.path.join(USERS_DIR, username)
        if not os.path.exists(user_dir):
            os.makedirs(user_dir)
        lock_note = " (runtime locked)" if runtime_locked else ""
        srv_note = f", {max_servers} server(s)" if max_servers > 1 else ""
        flash(f"User '{username}' created with {runtime_type.upper()} runtime{lock_note}{srv_note} and port {assigned_port}. Public link {site_url(assigned_port)}", "success")
    except sqlite3.IntegrityError:
        conn.rollback()
        flash("Username or server port already taken. Refresh and try again.", "error")
    except RuntimeError as exc:
        conn.rollback()
        flash(str(exc), 'error')
    conn.close()
    return redirect(url_for('admin'))

@app.route('/admin/update_max_servers/<int:user_id>', methods=['POST'])
@admin_required
def update_max_servers(user_id):
    conn = get_db()
    user = conn.execute("SELECT id, username, max_servers FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        conn.close()
        flash("User not found.", "error")
        return redirect(url_for('admin'))

    current_count = conn.execute("SELECT COUNT(*) FROM servers WHERE user_id=?", (user_id,)).fetchone()[0]
    action = (request.form.get('action') or 'save').strip().lower()
    if action == 'add_one':
        target_max = current_count + 1
    else:
        raw_val = (request.form.get('max_servers') or '').strip()
        if not raw_val.isdigit():
            conn.close()
            flash("Enter a valid number of servers (1 - 50).", "error")
            return redirect(url_for('admin'))
        target_max = int(raw_val)

    if target_max < 1 or target_max > 50:
        conn.close()
        flash("Server count must be between 1 and 50.", "error")
        return redirect(url_for('admin'))

    if target_max < current_count:
        conn.close()
        flash(f"'{user['username']}' currently has {current_count} servers. Delete unwanted server(s) first using each server's Delete button.", "error")
        return redirect(url_for('admin'))

    conn.execute("UPDATE users SET max_servers=? WHERE id=?", (target_max, user_id))
    created = provision_servers_for_user(conn, user_id, target_max)
    conn.commit()
    conn.close()
    if created:
        flash(f"Assigned {target_max} server(s) to '{user['username']}' (added {len(created)} new server(s)).", "success")
    else:
        flash(f"Server quota for '{user['username']}' set to {target_max}.", "success")
    return redirect(url_for('admin'))

@app.route('/admin/update_runtime/<int:user_id>', methods=['POST'])
@admin_required
def update_user_runtime(user_id):
    conn = get_db()
    user = conn.execute("SELECT id, username FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        conn.close()
        flash("User not found.", "error")
        return redirect(url_for('admin'))

    srv = _resolve_admin_target_server(conn, user_id)
    if not srv:
        conn.close()
        flash("Server not found for user.", "error")
        return redirect(url_for('admin'))

    new_runtime = (request.form.get('runtime_type') or srv['runtime_type'] or 'python').strip().lower()
    if new_runtime not in VALID_RUNTIMES:
        conn.close()
        flash("Invalid runtime selected.", "error")
        return redirect(url_for('admin'))

    action = (request.form.get('action') or 'save').strip().lower()
    current_locked = 1 if srv['runtime_locked'] else 0
    if action == 'toggle_lock':
        new_locked = 0 if current_locked else 1
    elif 'runtime_locked' in request.form:
        new_locked = 1 if request.form.get('runtime_locked') in ('1', 'on', 'true', 'yes') else 0
    else:
        new_locked = current_locked

    new_file, new_req, new_cmd = adapt_user_startup_for_runtime(
        os.path.abspath(srv['server_dir']),
        new_runtime,
        srv['startup_file'],
        srv['requirements_file'],
        srv['startup_command']
    )

    conn.execute(
        "UPDATE servers SET runtime_type=?, runtime_locked=?, startup_file=?, requirements_file=?, startup_command=? WHERE id=?",
        (new_runtime, new_locked, new_file, new_req, new_cmd, srv['id'])
    )
    sync_primary_server_to_user(conn, user_id)
    conn.commit()
    conn.close()

    lock_label = "Locked" if new_locked else "Unlocked"
    flash(f"Runtime for '{user['username']}' set to {new_runtime.upper()} ({lock_label}) [{srv['name']}].", "success")
    return redirect(url_for('admin'))

@app.route('/admin/update_port/<int:user_id>', methods=['POST'])
@admin_required
def update_user_port(user_id):
    conn = get_db()
    user = conn.execute("SELECT id, username FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        conn.close()
        flash("User not found.", "error")
        return redirect(url_for('admin'))

    srv = _resolve_admin_target_server(conn, user_id)
    if not srv:
        conn.close()
        flash("Server not found for user.", "error")
        return redirect(url_for('admin'))

    ok, new_port, err = validate_port_for_user(
        conn,
        request.form.get('port'),
        current_username=user['username'],
        current_port=srv['port'],
        include_owner=True,
        exclude_server_id=srv['id']
    )
    if not ok:
        conn.close()
        flash(err, "error")
        return redirect(url_for('admin'))

    if new_port != srv['port'] and proc_manager.get_status(srv['id']) == 'Running':
        conn.close()
        flash('Stop this server before changing its port.', 'error')
        return redirect(url_for('admin'))
    conn.execute("UPDATE servers SET port=? WHERE id=?", (new_port, srv['id']))
    sync_primary_server_to_user(conn, user_id)
    conn.commit()
    conn.close()
    with stats_lock:
        latest_stats.pop(srv['id'], None)
        latest_user_stats.pop(user['username'], None)
    flash(f"Updated port for '{user['username']}' to {new_port} [{srv['name']}].", "success")
    return redirect(url_for('admin'))

@app.route('/admin/block_port', methods=['POST'])
@admin_required
def block_port():
    raw_port = (request.form.get('port') or '').strip()
    if not raw_port.isdigit():
        flash("Invalid port number. Enter a valid port number (1 - 65535).", "error")
        return redirect(url_for('admin'))

    port_val = int(raw_port)
    if port_val < 1 or port_val > MAX_USER_PORT:
        flash(f"Port number must be between 1 and {MAX_USER_PORT}.", "error")
        return redirect(url_for('admin'))

    conn = get_db()
    existing = conn.execute("SELECT 1 FROM blocked_ports WHERE port=?", (port_val,)).fetchone()
    if existing:
        conn.close()
        flash(f"Port {port_val} is already blocked.", "error")
        return redirect(url_for('admin'))

    conn.execute("INSERT INTO blocked_ports (port) VALUES (?)", (port_val,))
    affected_servers = conn.execute(
        "SELECT s.id, s.name, s.user_id, u.username FROM servers s JOIN users u ON s.user_id = u.id WHERE s.port=?",
        (port_val,)
    ).fetchall()
    if any(proc_manager.get_status(item['id']) == 'Running' for item in affected_servers):
        conn.rollback()
        conn.close()
        flash('Stop the active server before blocking its port.', 'error')
        return redirect(url_for('admin'))
    reassigned = []
    touched_users = set()
    for s in affected_servers:
        new_free = find_free_port(conn, exclude_server_id=s['id'])
        if new_free is not None:
            conn.execute("UPDATE servers SET port=? WHERE id=?", (new_free, s['id']))
            reassigned.append(f"{s['username']} ({s['name']}) -> {new_free}")
        else:
            conn.execute("UPDATE servers SET port=NULL WHERE id=?", (s['id'],))
            reassigned.append(f"{s['username']} ({s['name']}) -> none")
        touched_users.add(s['user_id'])

    for uid in touched_users:
        sync_primary_server_to_user(conn, uid)
    conn.commit()
    conn.close()
    with stats_lock:
        for s in affected_servers:
            latest_stats.pop(s['id'], None)
            latest_user_stats.pop(s['username'], None)
    if reassigned:
        flash(f"Port {port_val} blocked. Reassigned server(s) to free ports: {', '.join(reassigned)}.", "success")
    else:
        flash(f"Port {port_val} added to blocked ports.", "success")
    return redirect(url_for('admin'))

@app.route('/admin/unblock_port/<int:port>', methods=['POST'])
@admin_required
def unblock_port(port):
    conn = get_db()
    conn.execute("DELETE FROM blocked_ports WHERE port=?", (port,))
    conn.commit()
    conn.close()
    flash(f"Port {port} unblocked.", "success")
    return redirect(url_for('admin'))

@app.route('/admin/users_ports')
@admin_required
def admin_users_ports():
    conn = get_db()
    ensure_all_users_have_ports(conn)
    conn.commit()
    rows = conn.execute("SELECT id, username, port, runtime_type, runtime_locked, max_servers FROM users ORDER BY id ASC").fetchall()
    srv_rows = conn.execute(
        "SELECT s.*, u.username FROM servers s JOIN users u ON s.user_id = u.id ORDER BY s.user_id ASC, s.id ASC"
    ).fetchall()
    conn.close()
    srv_counts = {}
    servers_out = []
    for s in srv_rows:
        srv_counts[s['user_id']] = srv_counts.get(s['user_id'], 0) + 1
        servers_out.append({
            'id': s['id'],
            'user_id': s['user_id'],
            'username': s['username'],
            'name': s['name'],
            'port': s['port'],
            'public_url': site_url(s['port']) if s['port'] else '',
            'runtime_type': s['runtime_type'] or 'python',
            'runtime_locked': bool(s['runtime_locked']),
            'status': proc_manager.get_status(s['id'])
        })
    return jsonify({
        'users': [
            {
                'id': r['id'],
                'username': r['username'],
                'port': r['port'],
                'runtime_type': r['runtime_type'] or 'python',
                'runtime_locked': bool(r['runtime_locked']),
                'max_servers': r['max_servers'] if r['max_servers'] is not None else 1,
                'server_count': srv_counts.get(r['id'], 0)
            }
            for r in rows
        ],
        'servers': servers_out
    })

@app.route('/admin/server/<int:server_id>/stop', methods=['POST'])
@admin_required
def admin_stop_server(server_id):
    proc_manager.stop(server_id)
    flash(f"Stopped server #{server_id}.", "success")
    return redirect(url_for('admin'))

@app.route('/admin/server/<int:server_id>/start', methods=['POST'])
@admin_required
def admin_start_server(server_id):
    ok, msg = proc_manager.start(server_id)
    if ok:
        flash(msg, "success")
    else:
        flash(msg, "error")
    return redirect(url_for('admin'))

@app.route('/admin/server/<int:server_id>/restart', methods=['POST'])
@admin_required
def admin_restart_server(server_id):
    ok, msg = proc_manager.restart(server_id)
    if ok:
        flash(msg, "success")
    else:
        flash(msg, "error")
    return redirect(url_for('admin'))

@app.route('/admin/server/<int:server_id>/delete', methods=['POST'])
@admin_required
def admin_delete_server(server_id):
    conn = get_db()
    srv = conn.execute(
        "SELECT s.*, u.username FROM servers s JOIN users u ON s.user_id = u.id WHERE s.id=?",
        (server_id,)
    ).fetchone()
    if not srv:
        conn.close()
        flash("Server not found.", "error")
        return redirect(url_for('admin'))

    proc_manager.stop(server_id)
    with console_lock:
        console_logs.pop(proc_manager._room_for(server_id), None)
    with stats_lock:
        latest_stats.pop(server_id, None)
        latest_user_stats.pop(srv['username'], None)

    abs_dir = os.path.abspath(srv['server_dir'])
    if os.path.exists(abs_dir):
        shutil.rmtree(abs_dir, ignore_errors=True)

    user_id = srv['user_id']
    conn.execute("DELETE FROM servers WHERE id=?", (server_id,))
    remaining_cnt = conn.execute("SELECT COUNT(*) FROM servers WHERE user_id=?", (user_id,)).fetchone()[0]
    conn.execute("UPDATE users SET max_servers=? WHERE id=?", (remaining_cnt, user_id))
    sync_primary_server_to_user(conn, user_id)
    conn.commit()
    conn.close()
    flash(f"Deleted '{srv['name']}' (#{server_id}) from '{srv['username']}'.", "success")
    return redirect(url_for('admin'))

@app.route('/admin/delete_user/<int:user_id>', methods=['POST'])
@admin_required
def delete_user(user_id):
    conn = get_db()
    user = conn.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
    if user:
        srv_rows = conn.execute("SELECT id, server_dir FROM servers WHERE user_id=?", (user_id,)).fetchall()
        proc_manager.stop(user['username'])
        with console_lock:
            for s in srv_rows:
                console_logs.pop(proc_manager._room_for(s['id']), None)
        with stats_lock:
            for s in srv_rows:
                latest_stats.pop(s['id'], None)
            latest_user_stats.pop(user['username'], None)
        for s in srv_rows:
            abs_sdir = os.path.abspath(s['server_dir'])
            if os.path.exists(abs_sdir):
                shutil.rmtree(abs_sdir, ignore_errors=True)
        conn.execute("DELETE FROM servers WHERE user_id=?", (user_id,))
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
        conn.commit()
        for base_dir in [os.path.join(USERS_DIR, user['username']), os.path.join(SERVERS_DIR, user['username'])]:
            if os.path.exists(base_dir):
                shutil.rmtree(base_dir, ignore_errors=True)
    conn.close()
    return redirect(url_for('admin'))

@app.route('/admin/update_limits/<int:user_id>', methods=['POST'])
@admin_required
def update_limits(user_id):
    cpu = _parse_limit_float(request.form.get('cpu'), 100)
    mem = _parse_limit_float(request.form.get('mem'), 512)
    disk = _parse_limit_float(request.form.get('disk'), 200)
    if DOCKER_MODE:
        try:
            docker_runtime.limits(dict(cpu_limit=cpu, mem_limit=mem, disk_limit=disk))
        except ValueError as exc:
            flash(str(exc), 'error')
            return redirect(url_for('admin'))
    conn = get_db()
    srv = _resolve_admin_target_server(conn, user_id)
    if srv:
        conn.execute("UPDATE servers SET cpu_limit=?, mem_limit=?, disk_limit=? WHERE id=?", (cpu, mem, disk, srv['id']))
        sync_primary_server_to_user(conn, user_id)
    else:
        conn.execute("UPDATE users SET cpu_limit=?, mem_limit=?, disk_limit=? WHERE id=?", (cpu, mem, disk, user_id))
    conn.commit()
    conn.close()
    return redirect(url_for('admin'))

@app.route('/admin/stop_user/<username>', methods=['POST'])
@admin_required
def stop_user(username):
    proc_manager.stop(username)
    return redirect(url_for('admin'))

@app.route('/admin/start_user/<username>', methods=['POST'])
@admin_required
def start_user(username):
    proc_manager.start(username)
    return redirect(url_for('admin'))

@app.route('/admin/restart_user/<username>', methods=['POST'])
@admin_required
def restart_user(username):
    proc_manager.restart(username)
    return redirect(url_for('admin'))

@app.route('/admin/toggle_suspend/<int:user_id>', methods=['POST'])
@admin_required
def toggle_suspend(user_id):
    conn = get_db()
    user = conn.execute("SELECT username, is_suspended FROM users WHERE id=?", (user_id,)).fetchone()
    if user:
        new_status = 0 if user['is_suspended'] else 1
        conn.execute("UPDATE users SET is_suspended=? WHERE id=?", (new_status, user_id))
        conn.commit()
        if new_status == 1:
            proc_manager.stop(user['username'])
            with socket_clients_lock:
                clients = [sid for sid, username in socket_clients.items() if username == user['username']]
            for sid in clients:
                socketio.server.disconnect(sid, namespace='/')
    conn.close()
    return redirect(url_for('admin'))

def get_user_dir(server_row=None):
    if server_row is not None:
        return server_row['server_dir']
    srv, _, _, _ = resolve_request_server()
    if srv is not None:
        return srv['server_dir']
    return os.path.join(USERS_DIR, session['username'])

@app.route('/admin/settings')
@admin_required
def get_settings():
    conn = get_db()
    val = conn.execute("SELECT value FROM settings WHERE key='auto_stop_enabled'").fetchone()[0]
    conn.close()
    return jsonify({'auto_stop_enabled': val == '1'})

@app.route('/admin/toggle_auto_stop', methods=['POST'])
@admin_required
def toggle_auto_stop():
    conn = get_db()
    current = conn.execute("SELECT value FROM settings WHERE key='auto_stop_enabled'").fetchone()[0]
    new_val = '0' if current == '1' else '1'
    conn.execute("UPDATE settings SET value=? WHERE key='auto_stop_enabled'", (new_val,))
    conn.commit()
    conn.close()
    return jsonify({'success': True, 'new_state': new_val == '1'})

def _get_resolved_server():
    srv, _, err, code = resolve_request_server()
    if err:
        return None, (jsonify({'success': False, 'error': err, 'message': err}), code)
    if DOCKER_MODE and request.endpoint in ('write_file', 'upload_file', 'unzip_file', 'zip_files', 'list_files', 'move_files', 'create_entry'):
        try:
            docker_runtime.prepare_workspace(srv, srv['server_dir'])
        except (ValueError, OSError, subprocess.SubprocessError):
            app.logger.exception('Workspace quota setup failed server=%s', srv['id'])
            return None, (jsonify(success=False, error='Workspace quota unavailable; contact administrator'), 503)
    return srv, None

@app.route('/api/console')
@login_required
def api_console():
    srv, err_resp = _get_resolved_server()
    if err_resp:
        return err_resp
    room = proc_manager._room_for(srv['id'])
    messages = console_history(room, request.args.get('after', 0, type=int))
    return jsonify(messages=messages), 200, {'Cache-Control': 'private, no-store'}


@app.route('/api/status')
@login_required
def status():
    srv, err_resp = _get_resolved_server()
    if err_resp:
        return err_resp
    port = srv['port']
    return jsonify({
        'server_id': srv['id'],
        'server_name': srv['name'],
        'status': proc_manager.get_status(srv['id']),
        'port': port,
        'public_url': site_url(port)
    })

@app.route('/api/stats')
@login_required
def api_stats():
    srv, err_resp = _get_resolved_server()
    if err_resp:
        return jsonify({'cpu': '0.0%', 'mem': '0.0 MB', 'disk': '0 B', 'proc_count': 0})
    sid = srv['id']
    with stats_lock:
        cached = latest_stats.get(sid)
    if cached and (time.time() - cached.get('updated_at', 0)) < 2.0 and not request.args.get('fresh'):
        return jsonify(cached)
    payload = compute_server_stats_snapshot(sid)
    return jsonify(payload or {'cpu': '0.0%', 'mem': '0.0 MB', 'disk': '0 B', 'proc_count': 0})

@app.route('/admin/stats')
@admin_required
def admin_stats():
    with stats_lock:
        user_snap = dict(latest_user_stats)
        srv_snap = {str(k): v for k, v in latest_stats.items()}
    return jsonify({'stats': user_snap, 'server_stats': srv_snap})

@app.route('/api/startup', methods=['GET', 'POST'])
@login_required
def startup_settings():
    username = session['username']
    if request.method == 'POST':
        data = request.json or {}
        conn = get_db()
        srv, user_row, err, code = resolve_request_server(conn)
        if err:
            conn.close()
            return jsonify({'success': False, 'message': err}), code

        srv_id = srv['id']
        srv_dir = srv['server_dir']
        current_port = srv['port']
        current_runtime = (srv['runtime_type'] or 'python').strip().lower() if srv['runtime_type'] in VALID_RUNTIMES else 'python'
        is_locked = bool(srv['runtime_locked'])

        requested_runtime = (data.get('runtime_type') or current_runtime).strip().lower()
        if requested_runtime not in VALID_RUNTIMES:
            conn.close()
            return jsonify({
                'success': False,
                'message': 'Invalid runtime selected.',
                'runtime_type': current_runtime,
                'runtime_locked': is_locked,
                'port': current_port,
                'server_id': srv_id
            }), 400

        if is_locked and requested_runtime != current_runtime:
            conn.close()
            current_label = RUNTIME_SPECS.get(current_runtime, {}).get('label', current_runtime.upper())
            return jsonify({
                'success': False,
                'message': f"Runtime option ({current_label}) is locked by admin. You cannot change it.",
                'runtime_type': current_runtime,
                'runtime_locked': True,
                'port': current_port,
                'server_id': srv_id
            }), 403

        runtime_type = current_runtime if is_locked else requested_runtime

        default_file = DEFAULT_STARTUP_FILES[runtime_type]
        startup_file = (data.get('startup_file') or default_file).strip() or default_file
        abs_srv_dir = os.path.abspath(srv_dir)
        os.makedirs(abs_srv_dir, exist_ok=True)
        abs_target = os.path.abspath(os.path.join(abs_srv_dir, startup_file))
        if not contained(abs_srv_dir, abs_target):
            conn.close()
            return jsonify({
                'success': False,
                'message': 'Invalid main file path.',
                'runtime_type': runtime_type,
                'runtime_locked': is_locked,
                'port': current_port,
                'server_id': srv_id
            }), 400

        if 'port' in data:
            raw_port = '' if data.get('port') is None else str(data.get('port')).strip()
            if raw_port == '':
                new_port = find_free_port(conn, exclude_server_id=srv_id)
                if new_port is None:
                    conn.close()
                    return jsonify({
                        'success': False,
                        'message': 'No free port available. Please change the port number.',
                        'runtime_type': runtime_type,
                        'runtime_locked': is_locked,
                        'port': current_port,
                        'server_id': srv_id
                    }), 400
                msg = f"Settings saved! Auto-assigned free port {new_port}."
            else:
                ok, new_port, err = validate_port_for_user(
                    conn,
                    raw_port,
                    current_username=username,
                    current_port=current_port,
                    include_owner=False,
                    exclude_server_id=srv_id
                )
                if not ok:
                    conn.close()
                    return jsonify({
                        'success': False,
                        'message': f"{err} Default free port: {current_port}.",
                        'runtime_type': runtime_type,
                        'runtime_locked': is_locked,
                        'port': current_port,
                        'server_id': srv_id
                    }), 400
                if proc_manager.get_status(srv_id) == 'Running' and new_port != current_port:
                    msg = f"Settings saved! Port updated to {new_port} (restart server to apply)."
                else:
                    msg = "Settings saved successfully!"
        else:
            new_port = current_port
            msg = "Settings saved successfully!"

        if new_port != current_port and proc_manager.get_status(srv_id) == 'Running':
            conn.close()
            return jsonify(success=False, message='Stop the server before changing its port.', port=current_port), 409
        default_req = RUNTIME_SPECS[runtime_type]['req_file']
        req_file = (data.get('requirements_file') or default_req).strip() or default_req
        extra_packages = data.get('extra_packages', '') or ''
        startup_command = data.get('startup_command')
        if startup_command is None:
            startup_command = RUNTIME_SPECS[runtime_type]['default_cmd']

        conn.execute(
            "UPDATE servers SET runtime_type=?, startup_file=?, requirements_file=?, extra_packages=?, startup_command=?, port=? WHERE id=?",
            (
                runtime_type,
                startup_file,
                req_file,
                extra_packages,
                startup_command,
                new_port,
                srv_id
            )
        )
        sync_primary_server_to_user(conn, user_row['id'])
        conn.commit()
        conn.close()
        with stats_lock:
            latest_stats.pop(srv_id, None)
            latest_user_stats.pop(username, None)
        return jsonify({
            'success': True,
            'server_id': srv_id,
            'server_name': srv['name'],
            'runtime_type': runtime_type,
            'runtime_locked': is_locked,
            'startup_file': startup_file,
            'port': new_port,
            'full_command': build_display_command(runtime_type, startup_file, new_port),
            'website_url': f"http://localhost:{new_port}",
            'public_url': site_url(new_port),
            'message': msg
        })
    else:
        conn = get_db()
        srv, _, err, code = resolve_request_server(conn)
        if err:
            conn.close()
            return jsonify({'success': False, 'message': err}), code
        srv_dir = srv['server_dir']
        os.makedirs(srv_dir, exist_ok=True)
        port_val = srv['port']
        runtime_type = (srv['runtime_type'] or 'python').lower() if srv['runtime_type'] in VALID_RUNTIMES else 'python'
        is_locked = bool(srv['runtime_locked'])
        startup_file = srv['startup_file'] or DEFAULT_STARTUP_FILES[runtime_type]
        resp = jsonify({
            'server_id': srv['id'],
            'server_name': srv['name'],
            'runtime_type': runtime_type,
            'runtime_locked': is_locked,
            'startup_file': startup_file,
            'requirements_file': srv['requirements_file'],
            'extra_packages': srv['extra_packages'],
            'full_command': build_display_command(runtime_type, startup_file, port_val),
            'startup_command': srv['startup_command'],
            'port': port_val,
            'website_url': f"http://localhost:{port_val}",
            'public_url': site_url(port_val),
            'available_files': list_user_runtime_files(srv_dir),
            'runtime_specs': RUNTIME_SPECS,
            'installed_runtimes': get_installed_runtimes()
        })
        conn.close()
        return resp

@app.route('/api/startup/free_port', methods=['GET'])
@login_required
def startup_free_port():
    conn = get_db()
    srv, _, err, code = resolve_request_server(conn)
    if err:
        conn.close()
        return jsonify({'success': False, 'message': err}), code
    free_port = find_free_port(conn, exclude_server_id=srv['id'])
    conn.close()
    if free_port is None:
        return jsonify({'success': False, 'message': 'No free port available.'}), 400
    return jsonify({'success': True, 'port': free_port})

@app.route('/api/start', methods=['POST'])
@login_required
def start_bot():
    srv, err_resp = _get_resolved_server()
    if err_resp:
        return err_resp
    success, msg = proc_manager.start(srv['id'], srv['server_dir'])
    return jsonify({'success': success, 'message': msg, 'server_id': srv['id']})

@app.route('/api/stop', methods=['POST'])
@login_required
def stop_bot():
    srv, err_resp = _get_resolved_server()
    if err_resp:
        return err_resp
    success = proc_manager.stop(srv['id'])
    return jsonify({'success': success, 'server_id': srv['id']})

@app.route('/api/restart', methods=['POST'])
@login_required
def restart_bot():
    srv, err_resp = _get_resolved_server()
    if err_resp:
        return err_resp
    success, msg = proc_manager.restart(srv['id'], srv['server_dir'])
    return jsonify({'success': success, 'message': msg, 'server_id': srv['id']})

def workspace_operation(handler):
    """Use the active server for all paths and serialize competing file changes."""
    @wraps(handler)
    def operation():
        srv, err_resp = _get_resolved_server()
        if err_resp:
            return err_resp
        try:
            with proc_manager._get_lock(srv['id']):
                return handler(os.path.abspath(srv['server_dir']), srv)
        except ExistingFiles as exc:
            return jsonify(success=False, message=str(exc), can_replace=True), 409
        except FileExistsError as exc:
            return jsonify(success=False, message=str(exc) if not exc.filename else 'Destination already exists.'), 409
        except FileNotFoundError as exc:
            return jsonify(success=False, message=str(exc) if not exc.filename else 'File or folder no longer exists.'), 404
        except (zipfile.BadZipFile, zlib.error, NotImplementedError, EOFError):
            return jsonify(success=False, message='This ZIP is damaged or uses an unsupported format.'), 400
        except ValueError as exc:
            return jsonify(success=False, message=str(exc)), 400
        except OSError as exc:
            if exc.errno in (errno.ENOSPC, getattr(errno, 'EDQUOT', errno.ENOSPC)):
                return jsonify(success=False, message='Insufficient workspace storage.'), 507
            app.logger.exception('File operation failed on server %s', srv['id'])
            return jsonify(success=False, message='File operation failed. Check permissions and refresh the folder.'), 500
    return operation


@app.route('/api/files')
@login_required
@workspace_operation
def list_files(user_dir, srv):
    path = request.args.get('path', '')
    try:
        target_dir = workspace_path(user_dir, path)
    except ValueError:
        return jsonify({'error': 'Unauthorized access'}), 403
    if not target_dir.is_dir():
        return jsonify(error='Folder no longer exists.'), 404

    files = []
    for f in os.listdir(target_dir):
        full_path = os.path.join(target_dir, f)
        if (os.path.islink(full_path) or not contained(user_dir, full_path)
                or (hasattr(os.path, 'isjunction') and os.path.isjunction(full_path))):
            continue
        try:
            stat = os.stat(full_path)
            files.append({
                'name': f,
                'is_dir': os.path.isdir(full_path),
                'size': stat.st_size if os.path.isfile(full_path) else 0,
                'modified': stat.st_mtime
            })
        except:
            continue

    files.sort(key=lambda x: (not x['is_dir'], x['name'].lower()))
    return jsonify({'files': files, 'current_path': path})


@app.route('/api/create', methods=['POST'])
@login_required
@workspace_operation
def create_entry(root, srv):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get('kind') not in ('file', 'folder'):
        raise ValueError('Choose File or Folder.')
    parent = workspace_path(root, data.get('path'))
    if not parent.is_dir():
        raise FileNotFoundError('Folder no longer exists.')
    name = data.get('name')
    if not isinstance(name, str) or not name.strip():
        raise ValueError('Enter a name.')
    name = name.strip()
    target = workspace_path(parent, name, name_only=True)
    if data['kind'] == 'folder':
        target.mkdir()
    else:
        if '.' not in name:
            name += '.txt'
            target = workspace_path(parent, name, name_only=True)
        with target.open('xb'):
            pass
    return jsonify(success=True, name=name), 201


@app.route('/api/move', methods=['POST'])
@login_required
@workspace_operation
def move_files(root, srv):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or 'destination' not in data:
        return jsonify(success=False, message='Choose a destination folder.'), 400
    names = data.get('filenames')
    move_entries(root, data.get('path', ''), data['destination'], names)
    return jsonify(success=True, count=len(names), destination=data['destination'])

@app.route('/api/read_file')
@login_required
def read_file():
    srv, err_resp = _get_resolved_server()
    if err_resp:
        return err_resp
    filename = request.args.get('filename') or ''
    if not filename:
        return jsonify({'error': 'Missing filename'}), 400
    path = request.args.get('path', '')
    user_dir = os.path.abspath(srv['server_dir'])
    file_path = os.path.abspath(os.path.join(user_dir, path, filename))

    if not contained(user_dir, file_path):
        return jsonify({'error': 'Unauthorized access'}), 403

    if filename.endswith('.exe'):
        return jsonify({'error': 'Cannot open .exe files'}), 400

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        return jsonify({'content': content})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/write_file', methods=['POST'])
@login_required
@workspace_operation
def write_file(user_dir, srv):
    data = request.json or {}
    filename = data.get('filename') or ''
    path = data.get('path', '')
    content = data.get('content')
    if not filename or content is None:
        return jsonify({'error': 'Missing filename or content'}), 400

    file_path = os.path.abspath(os.path.join(user_dir, path, filename))

    if not contained(user_dir, file_path):
        return jsonify({'error': 'Unauthorized access'}), 403

    try:
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def _sanitize_upload_relpath(raw_path):
    """Validate uploaded names without changing paths referenced by HTML, CSS or JS."""
    norm = (raw_path or '').replace('\\', '/')
    if not norm or norm.startswith('/'):
        return None
    raw_parts = [p for p in norm.split('/') if p and p != '.']
    for part in raw_parts:
        if (part.startswith('.') or part.endswith((' ', '.'))
                or re.search(r'[\x00-\x1f<>:"|?*]', part)
                or re.match(r'^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]) *(?:\.|$)', part, re.I)):
            return None
    return raw_parts or None

@app.route('/api/upload', methods=['POST'])
@login_required
@workspace_operation
def upload_file(root, srv):
    target_dir = workspace_path(root, request.args.get('path', ''))
    if not target_dir.is_dir():
        raise FileNotFoundError('The upload folder no longer exists.')
    files = [f for key in ('files', 'file') for f in request.files.getlist(key) if f.filename]
    empty_dirs = request.form.getlist('empty_dirs')
    rel_paths = request.form.getlist('relative_paths')
    if not files and not empty_dirs:
        raise ValueError('No file or folder selected.')
    if rel_paths and len(rel_paths) != len(files):
        raise ValueError('Each file needs its own relative path.')

    entries, saved_paths = [], []
    def upload_path(raw):
        parts = _sanitize_upload_relpath(raw)
        if not parts:
            raise ValueError(f'Invalid upload path: {raw}')
        return '/'.join(parts)

    for folder in empty_dirs:
        entries.append((upload_path(folder), None))
    for index, file in enumerate(files):
        relative = upload_path(rel_paths[index] if rel_paths else file.filename)
        entries.append((relative, file.save))
        saved_paths.append(relative)

    write_entries(target_dir, entries, overwrite=request.form.get('overwrite') == '1')
    return jsonify(success=True, uploaded_count=len(saved_paths), files=saved_paths)

@app.route('/api/delete', methods=['POST'])
@login_required
@workspace_operation
def delete_file(user_dir, srv):
    data = request.json or {}
    path_param = data.get('path', '')
    filenames = data.get('filenames', [data.get('filename')] if 'filename' in data else [])
    target_dir = os.path.abspath(os.path.join(user_dir, path_param))

    if not contained(user_dir, target_dir):
        return jsonify({'error': 'Unauthorized access'}), 403

    success_count = 0
    for filename in filenames:
        if not isinstance(filename, str) or os.path.basename(filename) in ('', '.', '..'):
            continue
        if filename in ['cloudflared.exe', 'tunnel.log']:
            kill_user_tunnels(server_dir=user_dir)
            time.sleep(0.5)

        file_path = os.path.join(target_dir, os.path.basename(filename))
        if contained(user_dir, file_path) and os.path.exists(file_path):
            try:
                if os.path.isdir(file_path): shutil.rmtree(file_path)
                else: os.remove(file_path)
                success_count += 1
            except: pass
    return jsonify({'success': success_count > 0, 'count': success_count})

@app.route('/api/rename', methods=['POST'])
@login_required
@workspace_operation
def rename_file(user_dir, srv):
    data = request.json or {}
    old_name = data.get('old_name')
    new_name = data.get('new_name')
    path_param = data.get('path', '')

    if not old_name or not new_name:
        return jsonify({'success': False, 'message': 'Missing names'}), 400

    old_path = os.path.abspath(os.path.join(user_dir, path_param, os.path.basename(old_name)))
    new_path = os.path.abspath(os.path.join(user_dir, path_param, os.path.basename(new_name)))

    if not contained(user_dir, old_path) or not contained(user_dir, new_path):
        return jsonify({'success': False, 'message': 'Unauthorized access'}), 403

    if not os.path.exists(old_path):
        return jsonify({'success': False, 'message': 'Source file not found'}), 404

    if os.path.exists(new_path):
        return jsonify({'success': False, 'message': 'Target name already exists'}), 400

    try:
        os.rename(old_path, new_path)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/download/<filename>')
@login_required
def download_file(filename):
    srv, err_resp = _get_resolved_server()
    if err_resp:
        return err_resp
    path_param = request.args.get('path', '')
    user_dir = os.path.abspath(srv['server_dir'])
    file_path = os.path.join(user_dir, path_param, os.path.basename(filename))
    if contained(user_dir, file_path) and os.path.exists(file_path) and os.path.isfile(file_path):
        return send_file(file_path, as_attachment=True)
    return "Not found", 404

@app.route('/api/unzip', methods=['POST'])
@login_required
@workspace_operation
def unzip_file(root, srv):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValueError('Select a ZIP file.')
    target_dir = workspace_path(root, data.get('path', ''))
    archive = workspace_path(target_dir, data.get('filename'), name_only=True)
    if archive.suffix.lower() != '.zip':
        raise ValueError('Select a ZIP file.')
    if not archive.is_file():
        raise FileNotFoundError('ZIP file no longer exists.')
    count = safe_extract(archive, target_dir, max_bytes=int(float(srv['disk_limit']) * 1024 * 1024),
                         overwrite=data.get('overwrite') is True)
    return jsonify(success=True, extracted_count=count)

@app.route('/api/zip', methods=['POST'])
@login_required
@workspace_operation
def zip_files(root, srv):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('files'), list) or not data['files']:
        raise ValueError('Select files or folders to zip.')
    target = workspace_path(root, data.get('path', ''))
    if not target.is_dir():
        raise FileNotFoundError('The folder no longer exists.')
    archive = workspace_path(target, data.get('zip_name', 'archive.zip'), name_only=True)
    if archive.suffix.lower() != '.zip':
        raise ValueError('Choose a name ending in .zip.')
    if archive.exists():
        raise FileExistsError('That name is already taken. Choose a new ZIP name.')
    paths = [workspace_path(target, name, name_only=True) for name in data['files']]
    if len(set(paths)) != len(paths):
        raise ValueError('Duplicate selection.')

    def build_archive(output):
        def add(path):
            relative = path.relative_to(target).as_posix()
            workspace_path(target, relative)
            if not path.is_file() and not path.is_dir():
                raise FileNotFoundError(f'Item unavailable: {relative}')
            z.write(path, relative)  # Include directory entries so empty folders survive.
            if path.is_dir():
                for child in path.iterdir():
                    add(child)

        with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED) as z:
            for path in paths:
                add(path)

    write_entries(target, [(archive.name, build_archive)])
    return jsonify(success=True)

# --- Socket.IO ---
@socketio.on('join')
def on_join(data):
    from flask_socketio import join_room
    username = session.get('username')
    if not username:
        return

    req_sid = None
    if isinstance(data, dict) and data.get('server_id') is not None:
        try:
            req_sid = int(data.get('server_id'))
        except (TypeError, ValueError):
            req_sid = None
    if req_sid is None:
        req_sid = session.get('active_server_id')

    conn = get_db()
    user = conn.execute("SELECT id FROM users WHERE username=? AND is_suspended=0", (username,)).fetchone()
    srv = None
    if user:
        if req_sid is not None:
            srv = conn.execute("SELECT * FROM servers WHERE id=? AND user_id=?", (req_sid, user['id'])).fetchone()
        if srv is None and req_sid is None:
            srv = conn.execute("SELECT * FROM servers WHERE user_id=? ORDER BY id ASC LIMIT 1", (user['id'],)).fetchone()
    conn.close()
    if not srv:
        return

    sid = srv['id']
    room = proc_manager._room_for(sid)
    after = data.get('after', 0) if isinstance(data, dict) else 0
    with console_lock:
        join_room(room)
        for message in console_history(room, after):
            emit('console_output', message)
        emit('console_ready', {'server_id': sid})
    with stats_lock:
        cached = latest_stats.get(sid)
    if not cached:
        cached = compute_server_stats_snapshot(sid)
    if cached:
        emit('stats', cached)

@app.route('/api/host-network')
@login_required
def host_network():
    srv, err_resp = _get_resolved_server()
    if err_resp:
        return err_resp
    if DOCKER_MODE:
        return jsonify(server_id=srv['id'], port=srv['port'], public_url=site_url(srv['port']),
                       external_verified=False, message='Use the HTTPS link through Cloudflare Tunnel.')
    result = website_network_status(srv['port'])
    result.update(platform=platform.system(), architecture=platform.machine(),
                  server_id=srv['id'], port=srv['port'])
    return jsonify(result)

# --- Cloudflare Tunnel ---
CLOUDFLARE_TOKEN_FILENAME = 'cloudfire.token.txt'

def load_cloudflare_tunnel_token():
    """Fetch the Cloudflare tunnel token from cloudfire.token.txt, falling back to TRIVOX_TUNNEL_TOKEN."""
    candidates = []
    for base in (DATA_DIR, app.root_path):
        path = os.path.join(base, CLOUDFLARE_TOKEN_FILENAME)
        if path not in candidates:
            candidates.append(path)

    for path in candidates:
        if os.path.isfile(path):
            try:
                with open(path, 'r', encoding='utf-8-sig') as fh:
                    for raw_line in fh:
                        line = raw_line.strip()
                        if not line or line.startswith('#'):
                            continue
                        if '=' in line and line.split('=', 1)[0].strip().upper() in ('TUNNEL_TOKEN', 'TRIVOX_TUNNEL_TOKEN', 'TOKEN'):
                            line = line.split('=', 1)[1].strip()
                        line = line.strip('"\'')
                        if line:
                            return line
            except OSError as exc:
                app.logger.warning('Failed reading %s: %s', path, exc)

    return (os.getenv('TRIVOX_TUNNEL_TOKEN') or '').strip()

def _cleanup_stale_main_tunnels(token_identifier):
    global main_tunnel_pid
    target_url = f'127.0.0.1:{PANEL_PORT}'
    for proc in psutil.process_iter(['name', 'cmdline']):
        try:
            if main_tunnel_pid and proc.pid == main_tunnel_pid:
                continue
            pname = (proc.info.get('name') or '').lower()
            if pname in ('cloudflared', 'cloudflared.exe'):
                cmdline = ' '.join(proc.info.get('cmdline') or [])
                if (token_identifier and token_identifier in cmdline) or ('--url' in cmdline and target_url in cmdline):
                    print(f"[*] Cleaning up stale main tunnel (PID: {proc.pid})")
                    proc.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

def start_cloudflare_tunnel():
    """Start local Cloudflare tunnel using token from cloudfire.token.txt (or TRIVOX_TUNNEL_TOKEN)."""
    token = load_cloudflare_tunnel_token()
    if not token:
        app.logger.info('Local tunnel disabled: cloudfire.token.txt / TRIVOX_TUNNEL_TOKEN is unset')
        return

    token_id = _extract_token_id(token)

    def run():
        global main_tunnel_pid
        time.sleep(2)
        try:
            _cleanup_stale_main_tunnels(token_id)
            executable = ensure_cloudflared(app.root_path)
            env = dict(os.environ, TUNNEL_TOKEN=token)
            log_path = os.path.join(DATA_DIR, 'cloudflared.log')
            print(f"[*] Starting Cloudflare Tunnel on {platform.system()} (token from {CLOUDFLARE_TOKEN_FILENAME})...")
            with open(log_path, 'a', encoding='utf-8') as log:
                process = subprocess.Popen(
                    [executable, 'tunnel', '--no-autoupdate', 'run',
                     '--url', f'http://127.0.0.1:{PANEL_PORT}'],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    env=env,
                    cwd=app.root_path
                )
            main_tunnel_pid = process.pid
            print(f"[+] Cloudflare Tunnel process initiated (PID: {process.pid}).")
            process.wait()
        except Exception as exc:
            print(f"[-] Failed to start Cloudflare Tunnel: {exc}")

    threading.Thread(target=run, daemon=True).start()


def auto_restart_bots():
    """Recover a fixed startup set. Explicit stops cancel any pending retries."""
    from contextlib import closing

    eligible = ("SELECT s.id FROM servers s JOIN users u ON s.user_id=u.id "
                "WHERE s.resume_on_boot=1 AND u.is_suspended=0")
    pending = None
    delays = (0, 3, 7, 15, 30, 60) if DOCKER_MODE else (0,)
    for delay in delays:
        if delay:
            time.sleep(delay)
        try:
            with closing(connect_db()) as db:
                wanted = {row[0] for row in db.execute(eligible)}
        except sqlite3.Error:
            app.logger.exception("Cannot read website recovery list")
            continue
        pending = wanted if pending is None else pending & wanted
        if not pending:
            return
        for sid in sorted(pending):
            try:
                def recover():
                    # The single-flight lock also serializes manual stop and restart.
                    with closing(connect_db()) as db:
                        if not db.execute(eligible + " AND s.id=?", (sid,)).fetchone():
                            return True, "Cancelled"
                    conf = proc_manager._resolve_server_conf(sid)
                    if not conf:
                        return True, "Deleted"
                    return proc_manager._start_locked(conf)

                if proc_manager.get_status(sid) == 'Running':
                    continue
                ok, message = proc_manager._run_single_flight(sid, recover, reject_if_running=True)
                if not ok:
                    app.logger.warning("Recovery of server %s failed: %s", sid, message)
            except Exception:
                app.logger.exception("Recovery of server %s failed", sid)

@app.route('/healthz')
def health():
    conn = connect_db()
    conn.execute('SELECT 1')
    conn.close()
    return jsonify(status='ok')


@socketio.on('connect')
def socket_connect(auth=None):
    conn = get_db()
    user = conn.execute('SELECT id FROM users WHERE username=? AND is_suspended=0', (session.get('username'),)).fetchone()
    conn.close()
    if not user:
        return False
    with socket_clients_lock:
        socket_clients[request.sid] = session['username']


socket_clients = {}
socket_clients_lock = threading.Lock()


@socketio.on('disconnect')
def socket_disconnect(reason=None):
    with socket_clients_lock:
        socket_clients.pop(request.sid, None)


def start_background_services():
    if os.getenv('TRIVOX_MANAGED_TUNNEL') != '1' and os.getenv('TRIVOX_ENV') != 'production':
        start_cloudflare_tunnel()
    threading.Thread(target=auto_restart_bots, daemon=True).start()


if __name__ == '__main__':
    if os.getenv('TRIVOX_ENV') == 'production':
        raise SystemExit('Use the documented single-worker Gunicorn service in production')
    if is_port_bound_on_system(PANEL_PORT):
        raise SystemExit(f'Port {PANEL_PORT} is already in use. This copy of Trivox did not start. '
                         'Stop the other server before running this app.py again.')
    print(f'Starting Trivox from {os.path.abspath(__file__)} on port {PANEL_PORT}')
    start_background_services()
    socketio.run(app, debug=False, use_reloader=False,
                 host=os.getenv('TRIVOX_BIND', '127.0.0.1'), port=PANEL_PORT,
                 allow_unsafe_werkzeug=True)

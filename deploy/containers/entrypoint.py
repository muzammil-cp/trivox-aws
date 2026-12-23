"""Runs INSIDE the tenant container, never on the panel host."""
import os
from pathlib import Path
import subprocess
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

runtime, entry, requirements, extras = sys.argv[1:5]
root = Path('/workspace').resolve()
target = (root / entry).resolve()
if not target.is_relative_to(root) or not target.is_file():
    raise SystemExit('Entry file must be an existing file inside /workspace')
if runtime == 'python':
    os.environ['PYTHONUSERBASE'] = '/workspace/.python'
    os.environ['PYTHONPATH'] = '/workspace/.python/lib/python%s.%s/site-packages' % sys.version_info[:2]
    req = (root / requirements).resolve() if requirements else None
    if req and (not req.is_relative_to(root)):
        raise SystemExit('Requirements path escapes workspace')
    if req and req.is_file():
        subprocess.run([sys.executable, '-m', 'pip', 'install', '--user', '--no-cache-dir', '-r', str(req)], check=True)
    packages = extras.split()
    if any(p.startswith('-') for p in packages):
        raise SystemExit('Package options are not supported')
    if packages:
        subprocess.run([sys.executable, '-m', 'pip', 'install', '--user', '--no-cache-dir', *packages], check=True)
    os.execv(sys.executable, [sys.executable, '-u', '/opt/hosted_python.py', str(target)])
elif runtime == 'html':
    import re
    import urllib.parse
    os.chdir(target.parent)
    class Handler(SimpleHTTPRequestHandler):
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
        def end_headers(self):
            self.send_header('Cache-Control', 'no-cache, must-revalidate')
            self.send_header('Accept-Ranges', 'bytes')
            super().end_headers()
        def _rewrite_root(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path in ('', '/'):
                quoted = '/' + urllib.parse.quote(target.name)
                self.path = quoted + (('?' + parsed.query) if parsed.query else '')
        def translate_path(self, path):
            resolved = Path(super().translate_path(path)).resolve()
            if not resolved.is_relative_to(target.parent) or any(
                part.startswith('.') for part in resolved.relative_to(target.parent).parts
            ):
                return '/dev/null/trivox-denied'
            return str(resolved)
        def _parse_range(self, total, mtime):
            raw = self.headers.get('Range', '')
            match = re.fullmatch(r'bytes=(\d{0,18})-(\d{0,18})', raw.strip())
            if not match or (not match.group(1) and not match.group(2)):
                return None
            if_range = self.headers.get('If-Range', '').strip()
            if if_range and if_range != self.date_time_string(mtime):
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
            if not self.headers.get('Range'):
                return False
            resolved = self.translate_path(self.path)
            if not os.path.isfile(resolved):
                return False
            try:
                fs = os.stat(resolved)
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
            ctype = self.guess_type(resolved)
            try:
                with open(resolved, 'rb') as f:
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
        def do_HEAD(self):
            self._rewrite_root()
            super().do_HEAD()
        def do_GET(self):
            self._rewrite_root()
            if self._serve_range_if_requested():
                return
            try:
                super().do_GET()
            except (BrokenPipeError, ConnectionResetError):
                pass
        def list_directory(self, path):
            self.send_error(403, 'Directory listing disabled')
            return None
    ThreadingHTTPServer(('0.0.0.0', int(os.environ['PORT'])), Handler).serve_forever()
else:
    raise SystemExit('Unsupported Python image runtime')

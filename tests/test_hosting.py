import ast
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import platform_support


class HostingTests(unittest.TestCase):
    def test_python_bind_scope(self):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        code = """
import socket
from deploy.containers import hosted_python
with socket.socket() as s:
    s.bind(('127.0.0.1', hosted_python.assigned_port))
    assert s.getsockname()[0] == '0.0.0.0'
with socket.socket() as s:
    s.bind(('127.0.0.1', 0))
    assert s.getsockname()[0] == '127.0.0.1'
"""
        subprocess.run([sys.executable, '-c', code], cwd=ROOT,
                       env={**os.environ, 'PORT': str(port)}, check=True, timeout=10)

    def test_cloud_assets(self):
        for system, arch, expected in [('Windows', 'AMD64', 'windows-amd64.exe'),
                                       ('Linux', 'aarch64', 'linux-arm64'),
                                       ('Darwin', 'arm64', 'darwin-arm64.tgz')]:
            self.assertEqual(platform_support.cloudflared_asset(system, arch), 'cloudflared-' + expected)
        with self.assertRaises(ValueError):
            platform_support.cloudflared_asset('Linux', 'unknown')

    def test_public_ip_override(self):
        with patch.dict(os.environ, {'PUBLIC_IP': '8.8.8.8'}):
            self.assertEqual(platform_support.public_ip(), '8.8.8.8')

    def test_no_port(self):
        with patch.object(platform_support, 'public_ip', return_value='8.8.8.8'):
            status = platform_support.website_network_status(None)
        self.assertFalse(status['http_ready'])
        self.assertFalse(status['external_verified'])

    def test_syntax(self):
        for name in ('app.py', 'platform_support.py', 'deploy/containers/hosted_python.py'):
            ast.parse((ROOT / name).read_text(encoding='utf-8-sig'))

    def test_ensure_cloudflared_prefers_local_binary(self):
        with tempfile.TemporaryDirectory() as folder:
            bin_name = 'cloudflared.exe' if os.name == 'nt' else 'cloudflared'
            local_bin = Path(folder) / bin_name
            local_bin.write_text('stub', encoding='utf-8')
            with patch.object(platform_support, 'executable_works', return_value=True), \
                 patch.object(platform_support.shutil, 'which', return_value=None):
                self.assertEqual(platform_support.ensure_cloudflared(folder), str(local_bin))

    def _panel_app(self):
        if 'app' in sys.modules:
            return sys.modules['app'], None
        temp = tempfile.TemporaryDirectory()
        env_patch = patch.dict(os.environ, {
            'TRIVOX_DATA_DIR': temp.name,
            'TRIVOX_ENV': 'test',
            'TRIVOX_SECRET_KEY': 'test-key',
            'TRIVOX_MANAGED_TUNNEL': '1',
        })
        env_patch.start()
        import importlib
        mod = importlib.import_module('app')
        mod.app.config['TESTING'] = True
        return mod, (env_patch, temp)

    def test_load_cloudflare_tunnel_token_from_file(self):
        panel_app, cleanup = self._panel_app()
        try:
            with tempfile.TemporaryDirectory() as folder:
                tok_file = Path(folder) / 'cloudfire.token.txt'
                tok_file.write_text('# comment\n\n  my-file-token-123  \n', encoding='utf-8')
                with patch.object(panel_app, 'DATA_DIR', folder), \
                     patch.object(panel_app.app, 'root_path', folder), \
                     patch.dict(os.environ, {'TRIVOX_TUNNEL_TOKEN': 'env-fallback'}, clear=False):
                    self.assertEqual(panel_app.load_cloudflare_tunnel_token(), 'my-file-token-123')

                tok_file.write_text('TUNNEL_TOKEN="quoted-token-456"\n', encoding='utf-8')
                with patch.object(panel_app, 'DATA_DIR', folder), \
                     patch.object(panel_app.app, 'root_path', folder):
                    self.assertEqual(panel_app.load_cloudflare_tunnel_token(), 'quoted-token-456')

                tok_file.unlink()
                with patch.object(panel_app, 'DATA_DIR', folder), \
                     patch.object(panel_app.app, 'root_path', folder), \
                     patch.dict(os.environ, {'TRIVOX_TUNNEL_TOKEN': 'env-fallback'}, clear=False):
                    self.assertEqual(panel_app.load_cloudflare_tunnel_token(), 'env-fallback')
        finally:
            if cleanup:
                cleanup[0].stop()
                cleanup[1].cleanup()

    def test_start_cloudflare_tunnel_uses_token_file(self):
        panel_app, cleanup = self._panel_app()
        started = threading.Event()
        captured = {}

        class DummyProc:
            pid = 42424
            def wait(self):
                return 0

        def fake_popen(cmd, **kwargs):
            captured['cmd'] = cmd
            captured['env'] = kwargs.get('env', {})
            started.set()
            return DummyProc()

        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'cloudfire.token.txt').write_text('token-from-file-abc', encoding='utf-8')
            orig_pid = panel_app.main_tunnel_pid
            try:
                with patch.object(panel_app, 'DATA_DIR', folder), \
                     patch.object(panel_app.app, 'root_path', folder), \
                     patch.object(panel_app, '_cleanup_stale_main_tunnels'), \
                     patch.object(panel_app, 'ensure_cloudflared', return_value='/usr/bin/cloudflared'), \
                     patch.object(panel_app.time, 'sleep'), \
                     patch.object(panel_app.subprocess, 'Popen', side_effect=fake_popen):
                    panel_app.start_cloudflare_tunnel()
                    self.assertTrue(started.wait(timeout=3))
                self.assertEqual(captured['env'].get('TUNNEL_TOKEN'), 'token-from-file-abc')
                self.assertNotIn('--token', captured['cmd'])
                self.assertIn('--url', captured['cmd'])
            finally:
                panel_app.main_tunnel_pid = orig_pid
                if cleanup:
                    cleanup[0].stop()
                    cleanup[1].cleanup()

    def test_site_url_prefers_cloudflare_domain_when_tunnel_configured(self):
        panel_app, cleanup = self._panel_app()
        try:
            with tempfile.TemporaryDirectory() as folder:
                (Path(folder) / 'cloudfire.token.txt').write_text('token-from-file-abc', encoding='utf-8')
                (Path(folder) / 'cloudflared.log').write_text(
                    'INF Updated config="{\\"ingress\\":[{\\"hostname\\":\\"panel.example.org\\"}]}"\n',
                    encoding='utf-8'
                )
                with patch.object(panel_app, 'DATA_DIR', folder), \
                     patch.object(panel_app.app, 'root_path', folder), \
                     patch.object(panel_app, 'PUBLIC_DOMAIN', 'http://127.0.0.1:8080'), \
                     patch.object(panel_app, 'SITES_DOMAIN', ''), \
                     patch.dict(os.environ, {'TRIVOX_ENV': 'development', 'TRIVOX_MANAGED_TUNNEL': '0'}, clear=False):
                    os.environ.pop('TRIVOX_PANEL_ORIGIN', None)
                    os.environ.pop('TRIVOX_CLOUDFLARE_ORIGIN', None)
                    self.assertEqual(panel_app.site_url(1111), 'https://panel.example.org/web/1111/')
        finally:
            if cleanup:
                cleanup[0].stop()
                cleanup[1].cleanup()


if __name__ == '__main__':
    unittest.main()

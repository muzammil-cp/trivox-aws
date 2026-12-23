"""Upload temporary ZIPs, start each runtime and verify its public path.

Use --docker for the release images or run directly with Python and Node.
All test users and files live in a temporary data directory.
"""
from contextlib import ExitStack, closing
from io import BytesIO
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
from urllib.parse import urlsplit
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
HOST = 'https://panel.invalid'
RUNTIMES = ('html', 'python', 'nodejs')


def test_archive(runtime):
    """Use only standard libraries, with a distinct response for each runtime."""
    data = BytesIO()
    with zipfile.ZipFile(data, 'w') as archive:
        archive.writestr('index.html', f'<h1>runtime-{runtime}</h1>')
        archive.writestr('assets/check.txt', runtime)
        if runtime == 'html':
            archive.writestr('clip.mp4', bytes(range(256)))
        elif runtime == 'python':
            archive.writestr('main.py', """import os
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
ThreadingHTTPServer(('127.0.0.1', int(os.environ['PORT'])), SimpleHTTPRequestHandler).serve_forever()
""")
        elif runtime == 'nodejs':
            archive.writestr('index.js', """const fs = require('node:fs');
require('node:http').createServer((req, res) => {
    const file = {'/': 'index.html', '/assets/check.txt': 'assets/check.txt'}[req.url];
    if (!file) return res.writeHead(404).end();
    res.setHeader('Content-Type', file.endsWith('html') ? 'text/html' : 'text/plain');
    res.end(fs.readFileSync(file));
}).listen(Number(process.env.PORT), '127.0.0.1');
""")
    data.seek(0)
    return data


def launch_local(stack, conf, directory, port):
    runtime, entry = conf['runtime_type'], conf['startup_file']
    if runtime == 'html':
        source = (ROOT / 'deploy/containers/entrypoint.py').read_text(encoding='utf8')
        source = source.replace("Path('/workspace')", "Path.cwd()").replace('0.0.0.0', '127.0.0.1')
        args = [sys.executable, '-u', '-c', source, 'html', entry, '', '']
    else:
        args = ['node', entry] if runtime == 'nodejs' else [sys.executable, '-u', entry]
    proc = subprocess.Popen(args, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env={**os.environ, 'PORT': str(port)}, text=True, errors='replace')
    stack.enter_context(proc)
    stack.callback(proc.terminate)
    return proc


def docker_launcher(stack):
    """Use the production run flags, with test-only container names and an isolated bridge."""
    import docker_runtime
    from deploy import verify_images

    prefix = 'trivox-check-' + secrets.token_hex(6)
    uid = getattr(os, 'getuid', lambda: 10001)() or 10001
    gid = getattr(os, 'getgid', lambda: 10001)() or 10001
    images = verify_images.main()
    # CodeBuild may not support the kernel bridge filtering needed for ICC.
    # Keep the normal shared bridge when possible. Otherwise give each test
    # container its own bridge so that no two runtimes share a network.
    create = ('network', 'create', '--driver', 'bridge')
    bridge = docker_runtime.call(*create, '--opt', 'com.docker.network.bridge.enable_icc=false',
                                 prefix, check=False)
    if bridge.returncode:
        print('Docker bridge setup failed:', bridge.stderr.strip(), file=sys.stderr, flush=True)
        if not os.environ.get('CODEBUILD_BUILD_ID'):
            bridge.check_returncode()
        print('CodeBuild: using a separate Docker bridge for each runtime', flush=True)
    else:
        stack.callback(docker_runtime.call, 'network', 'rm', prefix)

    def launch(conf, directory, port):
        name = prefix + '-' + conf['runtime_type']
        network = prefix
        if bridge.returncode:
            network = name + '-net'
            created = docker_runtime.call(*create, network, check=False)
            if created.returncode:
                raise RuntimeError(f'Cannot create {network}: {created.stderr.strip()}')
            stack.callback(docker_runtime.call, 'network', 'rm', network)
        args = docker_runtime.command(conf, directory, port, uid, gid)
        args[args.index('--network') + 1] = network
        args[args.index('--name') + 1] = name
        args[args.index('--label') + 1] = 'trivox.check=true'
        proc = subprocess.Popen(['docker', *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, text=True, encoding='utf-8', errors='replace')
        stack.enter_context(proc)
        stack.callback(docker_runtime.call, 'rm', '-f', name, check=False)
        print('Checking', conf['runtime_type'], 'with', docker_runtime.IMAGES[conf['runtime_type']])
        return proc

    def check_running():
        verify_images.verify_running([prefix + '-' + runtime for runtime in RUNTIMES], images)

    return launch, check_running


def exercise_sites(panel):
    with closing(panel.get_db()) as db:
        db.execute("INSERT INTO users(username,password,is_admin) VALUES('admin','unused',1)")
        db.commit()

    def client_for(username):
        client = panel.app.test_client()
        with client.session_transaction(base_url=HOST) as session:
            session.update(username=username, csrf_token='runtime-test')
        return client

    def post(client, route, **kwargs):
        return client.post(route, base_url=HOST, headers={'X-CSRF-Token': 'runtime-test', 'Origin': HOST}, **kwargs)

    admin = client_for('admin')
    public = panel.app.test_client()
    paths = set()
    for runtime in RUNTIMES:
        result = post(admin, '/admin/create_user', data=dict(
            username=runtime, runtime_type=runtime, password=secrets.token_hex(16)))
        assert result.status_code == 302
        client = client_for(runtime)
        upload = post(client, '/api/upload', data={'files': (test_archive(runtime), 'check.zip')})
        assert upload.json['success'], upload.json
        extraction = post(client, '/api/unzip', json={'filename': 'check.zip'})
        assert extraction.json['success'], extraction.json
        start = post(client, '/api/start')
        assert start.json['success'], start.json
        status = client.get('/api/status', base_url=HOST).json
        assert status['status'] == 'Running', status
        path = urlsplit(status['public_url']).path
        assert path.startswith('/web/') and path.endswith('/') and path not in paths, path
        paths.add(path)

        for _ in range(100):
            home = public.get(path, base_url=HOST)
            if home.status_code != 502:
                break
            time.sleep(0.1)
        assert home.status_code == 200 and f'runtime-{runtime}'.encode() in home.data, home.status_code
        assert public.get(path + 'assets/check.txt', base_url=HOST).data == runtime.encode()
        assert public.get(path + 'missing.html', base_url=HOST).status_code == 404
        if runtime == 'html':
            with public.get(path + 'clip.mp4', base_url=HOST, headers={'Range': 'bytes=10-19'}) as clip:
                assert clip.status_code == 206 and clip.data == bytes(range(10, 20))
                assert clip.headers['Content-Range'] == 'bytes 10-19/256'
        print('PASS', runtime, path, 'upload, extraction, launch and routing')


if __name__ == '__main__':
    with ExitStack() as stack:
        env = dict(line.split('=', 1) for line in (ROOT / 'deploy/trivox.env.example').read_text().splitlines()
                   if '=' in line)
        env.update(TRIVOX_BACKGROUND='0', TRIVOX_PANEL_ORIGIN=HOST, TRIVOX_SECRET_KEY=secrets.token_hex(32),
                   TRIVOX_DATA_DIR=stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ, env))
        import app
        app.app.config.update(TESTING=True)
        stack.enter_context(patch.object(app.docker_runtime, 'prepare_workspace'))
        if '--docker' in sys.argv:
            launch, check_running = docker_launcher(stack)
        else:
            def launch(*args):
                return launch_local(stack, *args)
        stack.enter_context(patch.object(app.docker_runtime, 'start', launch))
        stack.enter_context(patch.object(app.docker_runtime, 'stats', return_value=(0, 0, 1)))
        exercise_sites(app)
        if '--docker' in sys.argv:
            check_running()

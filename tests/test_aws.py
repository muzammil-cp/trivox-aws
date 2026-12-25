import importlib
from io import BytesIO
import json
import os
import shutil
import time
from pathlib import Path
import sqlite3
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from security_support import contained, safe_extract, move_entries
import docker_runtime
from deploy import verify_images
from tools.backup import create, restore


class PathTests(unittest.TestCase):
    def test_move_undo_when_second_rename_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'target').mkdir()
            for name in ('first', 'second'):
                (root / name).write_text(name)
            rename = Path.rename

            def interrupted(old, new):
                if old.name == 'second':
                    raise PermissionError('file in use')
                return rename(old, new)

            with patch.object(Path, 'rename', interrupted), self.assertRaises(PermissionError):
                move_entries(root, '', 'target', ['first', 'second'])
            self.assertEqual(list((root / 'target').iterdir()), [])
            for name in ('first', 'second'):
                self.assertEqual((root / name).read_text(), name)

    def test_sibling_prefix_denied(self):
        self.assertFalse(contained('/tmp/alice', '/tmp/alice-other/secrets'))
        self.assertFalse(contained('/tmp/alice', '/tmp/alice/../secret'))
        self.assertTrue(contained('/tmp/alice', '/tmp/alice/sub/file'))

    def test_zip_traversal_and_bomb_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / 'bad.zip'
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('good.txt', 'ok'); z.writestr('../escape.txt', 'bad')
            with self.assertRaises(ValueError): safe_extract(archive, Path(folder) / 'out')
            self.assertFalse((Path(folder) / 'out/good.txt').exists())
            with zipfile.ZipFile(archive, 'w') as z: z.writestr('file', '123456789')
            with self.assertRaises(ValueError): safe_extract(archive, folder, max_bytes=2)


class ContainerTests(unittest.TestCase):
    def test_host_check_rejects_an_outdated_running_image_even_with_the_same_tag(self):
        tag = docker_runtime.IMAGES['python']
        old = {'Config': {'Image': tag}, 'Name': 'trivox-server-1', 'Image': 'sha256:old'}
        with patch.object(verify_images, 'call') as call:
            call.return_value.stdout = json.dumps([old])
            with self.assertRaisesRegex(SystemExit, 'Restart this site'):
                verify_images.verify_running(['trivox-server-1'], {tag: 'sha256:new'})

    def test_image_verification_rejects_stale_base_or_launchers(self):
        config = {'Labels': {}, 'Entrypoint': ['python', '-u', '/opt/trivox-entrypoint.py']}
        image = {'Config': config, 'Os': 'linux', 'Architecture': 'amd64'}
        with patch.object(verify_images, 'call') as call:
            call.return_value.stdout = json.dumps([image])
            with self.assertRaisesRegex(SystemExit, 'outdated base'):
                verify_images.main()
            base = (verify_images.SOURCES / 'Dockerfile.python').read_text().splitlines()[0].split('=', 1)[1]
            config['Labels']['trivox.base'] = base
            call.side_effect = [SimpleNamespace(stdout=json.dumps([image])),
                                SimpleNamespace(stdout='incorrect  /opt/hosted_python.py')]
            with self.assertRaisesRegex(SystemExit, 'stale runtime files'):
                verify_images.main()

    def conf(self):
        return dict(id=4, runtime_type='python', startup_file='main.py', requirements_file='requirements.txt',
                    extra_packages='', cpu_limit=25, mem_limit=128, disk_limit=100)

    def test_restricted_command_and_no_inherited_secret(self):
        with patch.dict(os.environ, {'AWS_SECRET_ACCESS_KEY': 'never-pass-me'}):
            args = docker_runtime.command(self.conf(), '/tmp/work', 5001, 1001, 1001)
        for value in ['ALL', 'no-new-privileges:true', '--read-only', '1001:1001', '127.0.0.1:5001:5001']:
            self.assertIn(value, args)
        self.assertNotIn('never-pass-me', ' '.join(args))
        self.assertNotIn('/var/run/docker.sock', ' '.join(args))

    def test_invalid_runtime_path_and_limits(self):
        for field, value in [('runtime_type', 'php'), ('startup_file', '../secret.py'),
                             ('cpu_limit', float('nan')), ('mem_limit', 1), ('disk_limit', -1)]:
            conf = self.conf(); conf[field] = value
            with self.assertRaises(ValueError): docker_runtime.command(conf, '/tmp/work', 5001, 1001, 1001)


class BackupTests(unittest.TestCase):
    def test_restore_rebases_paths_and_stops_workloads(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder); data = base / 'data'; data.mkdir()
            workspace = data / 'users/alice'; workspace.mkdir(parents=True)
            (workspace / 'main.py').write_text('print(42)')
            with sqlite3.connect(data / 'database.db') as db:
                db.execute('CREATE TABLE servers(id INTEGER,server_dir TEXT,is_running INTEGER,resume_on_boot INTEGER)')
                db.execute('CREATE TABLE users(is_running INTEGER)')
                db.execute('INSERT INTO servers VALUES(1,?,1,1)', (str(workspace),))
                db.execute('INSERT INTO users VALUES(1)')
            db.close()
            archive = base / 'backup.tar.gz'; create(data, archive)
            target = base / 'restore'; restore(archive, target)
            self.assertEqual((target / 'users/alice/main.py').read_text(), 'print(42)')
            with sqlite3.connect(target / 'database.db') as db:
                self.assertEqual(db.execute('SELECT server_dir,is_running,resume_on_boot FROM servers').fetchone(),
                                 (str(target / 'users/alice'), 0, 0))
            db.close()
            with self.assertRaises(ValueError): restore(archive, target)

    def test_restore_rejects_links(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / 'bad.tar.gz'
            with tarfile.open(archive, 'w:gz') as tar:
                info = tarfile.TarInfo('users/link'); info.type = tarfile.SYMTYPE; info.linkname = '/etc'; tar.addfile(info)
            with self.assertRaises(ValueError): restore(archive, Path(folder) / 'out')


class PanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.env = patch.dict(os.environ, {'TRIVOX_DATA_DIR': cls.temp.name, 'TRIVOX_BACKGROUND': '0',
                                         'TRIVOX_ENV': 'test', 'TRIVOX_SECRET_KEY': 'test-key',
                                         'TRIVOX_EXECUTION_MODE': 'local', 'TRIVOX_MANAGED_TUNNEL': '1'})
        cls.env.start(); cls.panel = importlib.import_module('app'); cls.panel.app.config['TESTING'] = True
        from werkzeug.security import generate_password_hash
        with cls.panel.get_db() as db:
            for uid, name in [(1,'alice'), (2,'bob'), (3,'admin')]:
                db.execute('INSERT INTO users(id,username,password,is_admin) VALUES(?,?,?,?)',
                           (uid,name,generate_password_hash('long-test-password'),int(uid == 3)))
                path = Path(cls.temp.name) / 'users' / name; path.mkdir(parents=True)
                (path / 'main.py').write_text('print(42)')
                db.execute('INSERT INTO servers(id,user_id,name,server_dir,port) VALUES(?,?,?,?,?)',
                           (uid,uid,'Server 1',str(path),5000+uid))
        db.close()

    @classmethod
    def tearDownClass(cls):
        cls.env.stop(); cls.temp.cleanup()

    def client(self, username='alice'):
        client = self.panel.app.test_client()
        with client.session_transaction() as session:
            session.update(username=username, is_admin=username == 'admin', csrf_token='known-test-token')
        return client

    def test_login_template_and_csrf(self):
        client = self.panel.app.test_client()
        self.assertIn(b'csrf-token', client.get('/login').data)
        self.assertEqual(client.post('/login', data={'username':'alice','password':'x'}).status_code,403)

    def test_console_history_is_private_and_resumes_after_last_message(self):
        panel = self.panel
        client = self.client()
        url = '/api/console?server_id=1'
        with patch.object(panel, 'console_logs', {}):
            room = panel.proc_manager._room_for(1)
            panel.console_write(room, 'first')
            response = client.get(url)
            self.assertIn('no-store', response.headers['Cache-Control'])
            cursor = response.json['messages'][0]['seq']
            self.assertEqual(self.client('bob').get(url).status_code, 403)
            self.assertEqual(panel.app.test_client().get(url).status_code, 401)
            panel.console_write(room, 'second')
            messages = client.get(f'{url}&after={cursor}').json['messages']
            self.assertEqual([m['data'] for m in messages], ['second'])
            sock = panel.socketio.test_client(panel.app, flask_test_client=client)
            try:
                sock.emit('join', {'server_id': 1, 'after': cursor})
                events = sock.get_received()
                self.assertEqual([e['args'][0] for e in events if e['name'] == 'console_output'], messages)
                self.assertTrue(any(e['name'] == 'console_ready' for e in events))
            finally:
                sock.disconnect()

    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_node_output_survives_fast_exit_and_metrics_cleanup(self):
        panel = self.panel
        client = self.client()
        with tempfile.TemporaryDirectory() as folder, patch.object(panel, 'console_logs', {}), \
                patch.object(panel, 'DB_PATH', str(Path(folder) / 'console.db')), \
                patch.object(panel, 'kill_user_python_processes'), \
                patch.object(panel, 'proc_manager', panel.ProcessManager()):
            panel.init_db()
            (Path(folder) / 'index.js').write_text(
                "console.log('Node ready'); process.stderr.write('partial error'); process.exitCode = 7;")
            with panel.connect_db() as db:
                db.execute("INSERT INTO users (id,username,password) VALUES (1,'alice','unused')")
                db.execute("""INSERT INTO servers (id,user_id,name,server_dir,port,runtime_type,
                              startup_file,requirements_file,startup_command)
                              VALUES (1,1,'test',?,?,'nodejs','index.js','package.json','node index.js')""",
                           (folder, panel.get_free_port()))
            db.close()
            result = client.post('/api/start?server_id=1', headers={'X-CSRF-Token': 'known-test-token'})
            self.assertTrue(result.json['success'], result.json)
            process = panel.proc_manager.processes[1]['process']
            self.assertEqual(process.wait(timeout=8), 7)
            panel.measure_server_process_tree(1)
            self.assertNotIn(1, panel.proc_manager.processes)
            deadline = time.monotonic() + 3
            while True:
                messages = client.get('/api/console?server_id=1').json['messages']
                output = ''.join(m['data'] for m in messages)
                if 'exited with code 7' in output or time.monotonic() > deadline:
                    break
                time.sleep(.02)
            self.assertIn('Starting Node.js', output)
            self.assertIn('Node ready', output)
            self.assertIn('partial error', output)
            self.assertIn('exited with code 7', output)

    def test_recovery_retries_and_honors_stop_and_suspension(self):
        panel = self.panel
        manager = panel.proc_manager
        attempts = []
        live = set()

        def launch(conf):
            sid = conf['id']
            attempts.append(sid)
            if len(attempts) == 1:
                raise RuntimeError('Docker temporarily unavailable')
            live.add(sid)
            return True, 'started'

        def pause(seconds):
            if seconds == 3:
                manager.stop(2)

        with tempfile.TemporaryDirectory() as folder, patch.object(panel, 'DB_PATH', str(Path(folder)/'test.db')):
            panel.init_db()
            with panel.connect_db() as db:
                for sid in range(1, 5):
                    db.execute('INSERT INTO users(id,username,password,is_suspended) VALUES(?,?,?,?)',
                               (sid, str(sid), 'unused', int(sid == 3)))
                    db.execute('INSERT INTO servers(id,user_id,name,server_dir,resume_on_boot) VALUES(?,?,?,?,?)',
                               (sid, sid, 'site', folder, int(sid != 4)))
            db.close()
            with patch.object(panel, 'DOCKER_MODE', True), patch.object(panel.docker_runtime, 'stop'), \
                    patch.object(panel, 'kill_user_python_processes'), patch.object(panel.time, 'sleep', pause), \
                    patch.object(manager, '_start_locked', launch), \
                    patch.object(manager, 'get_status', lambda sid: 'Running' if sid in live else 'Stopped'):
                panel.auto_restart_bots()
                self.assertEqual(attempts, [1, 2, 1])
                live.clear()
                panel.auto_restart_bots()
                self.assertEqual(attempts, [1, 2, 1, 1])

    def test_authenticated_pages_render(self):
        for username, route in [('alice','/dashboard'),('alice','/servers'),('admin','/admin')]:
            response = self.client(username).get(route, follow_redirects=True)
            self.assertEqual(response.status_code,200)
            self.assertIn(b'js/security.js',response.data)
            if route == '/dashboard':
                self.assertIn(b'openCreateDialog()">+ New</button>', response.data)
                self.assertIn(b'data-kind="folder"', response.data)
                self.assertIn(b'data-kind="file"', response.data)

    def test_login_rotates_session(self):
        client = self.panel.app.test_client()
        client.get('/login')
        with client.session_transaction() as session:
            token=session['csrf_token']; session['untrusted_old_value']='old'
        response=client.post('/login',data={'username':'alice','password':'long-test-password','csrf_token':token})
        self.assertEqual(response.status_code,302)
        with client.session_transaction() as session:
            self.assertEqual(session['username'],'alice')
            self.assertNotIn('untrusted_old_value',session)

    def test_mutation_requires_csrf_and_ownership(self):
        client = self.client(); payload = {'filename':'main.py','content':'safe'}
        self.assertEqual(client.post('/api/write_file?server_id=1',json=payload).status_code,403)
        headers = {'X-CSRF-Token':'known-test-token'}
        self.assertEqual(client.post('/api/write_file?server_id=2',json=payload,headers=headers).status_code,403)
        self.assertEqual(client.post('/api/write_file?server_id=1',json=payload,headers=headers).status_code,200)

    def test_file_prefix_escape_rejected(self):
        self.assertEqual(self.client().get('/api/read_file?server_id=1&path=../bob&filename=main.py').status_code,403)

    def test_create_in_current_folder(self):
        client = self.client()
        headers = {'X-CSRF-Token': 'known-test-token'}
        url = '/api/create?server_id=1'
        with tempfile.TemporaryDirectory(dir=Path(self.temp.name) / 'users' / 'alice') as folder:
            root = Path(folder)
            payload = dict(path=root.name, kind='folder', name='docs')
            self.assertEqual(client.post(url, json=payload).status_code, 403)
            self.assertEqual(client.post('/api/create?server_id=2', json=payload, headers=headers).status_code, 403)
            self.assertEqual(client.post(url, json=payload, headers=headers).status_code, 201)
            payload.update(path=root.name + '/docs', kind='file')
            for name, expected in [('notes', 'notes.txt'), ('index.html', 'index.html'), ('.env', '.env')]:
                payload.update(name=name)
                self.assertEqual(client.post(url, json=payload, headers=headers).status_code, 201)
                target = root / 'docs' / expected
                self.assertEqual(target.read_bytes(), b'')
                target.write_bytes(b'keep')
                self.assertEqual(client.post(url, json=payload, headers=headers).status_code, 409)
                self.assertEqual(target.read_bytes(), b'keep')
            for name in ('../bad', 'a/b', ' ', '..'):
                payload.update(name=name)
                self.assertEqual(client.post(url, json=payload, headers=headers).status_code, 400)

    def test_move_selection_boundaries_and_conflicts(self):
        client = self.client()
        headers = {'X-CSRF-Token': 'known-test-token'}
        root = Path(self.temp.name) / 'users' / 'alice'
        with tempfile.TemporaryDirectory(dir=root) as folder:
            source = Path(folder)
            (source / 'pictures/nested').mkdir(parents=True)
            (source / 'pictures/nested/photo.jpg').write_bytes(b'photo')
            (source / 'a page.html').write_text('new')
            (source / 'other').mkdir()
            (source / 'other/a page.html').write_text('old')
            names = ['pictures', 'a page.html']
            payload = dict(path=source.name, filenames=names, destination='')
            url = '/api/move?server_id=1'
            self.assertEqual(client.post(url, json=payload).status_code, 403)
            self.assertEqual(client.post('/api/move?server_id=2', json=payload, headers=headers).status_code, 403)
            for change, code in [
                ({'destination': source.name}, 400),
                ({'destination': source.name + '/pictures/nested'}, 400),
                ({'destination': source.name + '/other'}, 409),
                ({'destination': source.name + '/missing'}, 404),
                ({'destination': '../bob'}, 400), ({'path': '../bob'}, 400),
                ({'destination': '/outside'}, 400), ({'destination': None}, 400),
                ({'filenames': []}, 400), ({'filenames': ['pictures', 'pictures']}, 400),
                ({'filenames': ['../main.py']}, 400), ({'filenames': ['pictures', 'gone']}, 404),
            ]:
                with self.subTest(change=change):
                    result = client.post(url, json={**payload, **change}, headers=headers)
                    self.assertEqual(result.status_code, code, result.json)
                    self.assertTrue((source / 'pictures/nested/photo.jpg').is_file())
                    self.assertEqual((source / 'a page.html').read_text(), 'new')
                    self.assertEqual((source / 'other/a page.html').read_text(), 'old')
            result = client.post(url, json=payload, headers=headers)
            self.assertEqual(result.json['count'], 2)
            self.assertEqual((root / 'pictures/nested/photo.jpg').read_bytes(), b'photo')
            self.assertFalse((source / 'pictures').exists())
            payload.update(path='', destination=source.name)
            self.assertTrue(client.post(url, json=payload, headers=headers).json['success'])

    def test_folder_upload_and_replacement(self):
        client = self.client()
        headers = {'X-CSRF-Token': 'known-test-token'}
        with tempfile.TemporaryDirectory(dir=Path(self.temp.name) / 'users/alice') as folder:
            root = Path(folder)
            url = '/api/upload?server_id=1&path=' + root.name

            def upload(paths, **other):
                data = {'files': [(BytesIO(b'data'), Path(p).name) for p in paths],
                        'relative_paths': paths, **other}
                return client.post(url, data=data, headers=headers)

            page = 'site/next page.html'
            for bad in ('../outside', 'site', page, page + '/child'):
                self.assertEqual(upload([page, bad]).status_code, 400)
                self.assertEqual(list(root.iterdir()), [])
            result = upload([page, 'site/日本語.jpg'], empty_dirs=['site/empty'])
            self.assertEqual(result.json['uploaded_count'], 2)
            self.assertTrue((root / 'site/empty').is_dir())
            self.assertEqual((root / 'site/日本語.jpg').read_bytes(), b'data')
            (root / page).write_bytes(b'original')
            conflict = upload(['fresh', page])
            self.assertEqual(conflict.status_code, 409)
            self.assertTrue(conflict.json['can_replace'])
            self.assertEqual((root / page).read_bytes(), b'original')
            self.assertFalse((root / 'fresh').exists())
            self.assertTrue(upload([page], overwrite='1').json['success'])
            self.assertEqual((root / page).read_bytes(), b'data')
            self.assertEqual(client.get('/api/files?server_id=1&path=' + root.name + '/gone').status_code, 404)
            self.assertFalse((root / 'gone').exists())

    def test_unzip_corruption_conflict_and_empty_directories(self):
        client = self.client()
        headers = {'X-CSRF-Token': 'known-test-token'}
        with tempfile.TemporaryDirectory(dir=Path(self.temp.name) / 'users/alice') as folder:
            root = Path(folder)
            archive = root / 'Site.ZIP'
            original = root / 'index.html'
            original.write_text('original')

            def unzip(**other):
                payload = dict(path=root.name, filename=archive.name, **other)
                return client.post('/api/unzip?server_id=1', headers=headers, json=payload)

            for bad in ('../outside', 'D:/file', archive.name, 'pages', 'pages/./section.html'):
                with zipfile.ZipFile(archive, 'w') as z:
                    z.writestr('index.html', 'changed')
                    z.writestr('pages\\section.html', 'ok')
                    z.writestr(bad, 'invalid')
                self.assertEqual(unzip(overwrite=True).status_code, 400)
                self.assertEqual(original.read_text(), 'original')
                self.assertFalse((root / 'pages').exists())
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('index.html', 'changed')
                z.writestr('pages/empty/', '')
                z.writestr('pages\\section.html', 'valid payload')
            good = archive.read_bytes()
            archive.write_bytes(good.replace(b'valid payload', b'wrong payload'))
            self.assertEqual(unzip(overwrite=True).status_code, 400)
            self.assertFalse((root / 'pages').exists())
            self.assertEqual(original.read_text(), 'original')
            self.assertFalse(list(root.glob('.trivox-*')))
            archive.write_bytes(good)
            self.assertTrue(unzip().json['can_replace'])
            self.assertEqual(unzip(overwrite=True).json['extracted_count'], 2)
            self.assertTrue((root / 'pages/empty').is_dir())
            self.assertEqual((root / 'pages/section.html').read_text(), 'valid payload')
            self.assertEqual(original.read_text(), 'changed')

    def test_zip_round_trip_keeps_empty_folders_and_protects_existing_archive(self):
        client = self.client()
        headers = {'X-CSRF-Token': 'known-test-token'}
        with tempfile.TemporaryDirectory(dir=Path(self.temp.name) / 'users/alice') as folder:
            root = Path(folder)
            (root / 'files/empty').mkdir(parents=True)
            (root / 'files/picture.jpg').write_bytes(b'picture')
            archive = root / 'bundle.zip'
            payload = dict(path=root.name, files=['files'], zip_name=archive.name)
            url = '/api/zip?server_id=1'
            self.assertTrue(client.post(url, json=payload, headers=headers).json['success'])
            saved = archive.read_bytes()
            (root / 'files').rename(root / 'source')
            self.assertEqual(client.post(url, json={**payload, 'files': ['source']}, headers=headers).status_code, 409)
            self.assertEqual(archive.read_bytes(), saved)
            result = client.post('/api/unzip?server_id=1', json=dict(path=root.name, filename=archive.name),
                                 headers=headers)
            self.assertEqual(result.json['extracted_count'], 1)
            self.assertTrue((root / 'files/empty').is_dir())
            self.assertEqual((root / 'files/picture.jpg').read_bytes(), b'picture')

    def test_admin_recheck_and_post_only_delete(self):
        client = self.client()
        with client.session_transaction() as session: session['is_admin'] = True
        self.assertEqual(client.post('/admin/toggle_auto_stop',headers={'X-CSRF-Token':'known-test-token'}).status_code,403)
        self.assertEqual(self.client('admin').get('/admin/delete_user/1').status_code,405)

    def test_socket_authentication_and_cross_origin_rejection(self):
        self.assertFalse(self.panel.socketio.test_client(self.panel.app).is_connected())
        client = self.client(); sock = self.panel.socketio.test_client(self.panel.app,flask_test_client=client)
        self.assertTrue(sock.is_connected()); sock.emit('join',{'server_id':2})
        self.assertEqual(sock.get_received(),[]); sock.disconnect()
        response = client.get('/socket.io/?EIO=4&transport=polling',headers={'Origin':'https://evil.invalid'})
        self.assertEqual(response.status_code,400)

    def test_separate_site_host(self):
        from flask import Response
        with patch.object(self.panel,'SITES_DOMAIN','sites.example'), patch.object(self.panel,'_forward_to_user_port',return_value=Response('tenant')) as forward:
            response = self.panel.app.test_client().get('/hello',base_url='https://s5001.sites.example')
            self.assertEqual(response.data,b'tenant'); forward.assert_called_once_with(5001,'hello')
            self.assertEqual(self.panel.site_url(5001),'https://s5001.sites.example/')

    def test_production_without_secret_fails_closed(self):
        from flask import Flask
        from panel_security import configure
        with patch.dict(os.environ, {'TRIVOX_ENV':'production','TRIVOX_SECRET_KEY':''}):
            with self.assertRaises(RuntimeError): configure(Flask('invalid'))

    def test_suspend_disconnects_active_socket(self):
        client=self.client()
        sock=self.panel.socketio.test_client(self.panel.app,flask_test_client=client)
        admin=self.client('admin')
        try:
            response=admin.post('/admin/toggle_suspend/1',headers={'X-CSRF-Token':'known-test-token'})
            self.assertEqual(response.status_code,302)
            self.assertFalse(sock.is_connected())
            self.assertEqual(client.get('/api/status?server_id=1').status_code,403)
        finally:
            with self.panel.get_db() as db:
                db.execute('UPDATE users SET is_suspended=0 WHERE id=1')
            db.close()


if __name__ == '__main__': unittest.main()

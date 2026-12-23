"""Exercise the release boundary without AWS calls or real service operations."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from deploy import update


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.zip = self.root / 'release.zip'
        self.app = self.root / 'trivox'
        self.app.mkdir()
        (self.app / 'app.py').write_text('old')
        self.versions = self.root / 'releases'
        self.candidate = self.versions / 'candidate'
        self.candidate.mkdir(parents=True)
        for name, value in [('APP', self.app), ('VERSIONS', self.versions)]:
            p = patch.object(update, name, value)
            p.start()
            self.addCleanup(p.stop)

    def make_archive(self, name='app.py', mismatch=False):
        raw = b'print("hello")'
        sha = hashlib.sha256(raw).hexdigest()
        with zipfile.ZipFile(self.zip, 'w') as archive:
            archive.writestr(name, b'different' if mismatch else raw)
            archive.writestr('RELEASE.sha256', f'{sha}  {name}\n')
        return hashlib.sha256(self.zip.read_bytes()).hexdigest()

    def test_approved_content_only(self):
        digest = self.make_archive()
        update.unpack(self.zip, self.candidate, digest)
        self.assertEqual((self.candidate / 'app.py').read_bytes(), b'print("hello")')
        self.assertEqual((self.app / 'app.py').read_text(), 'old')

    def test_wrong_hash_paths_and_data_directories_rejected(self):
        self.make_archive()
        with self.assertRaisesRegex(RuntimeError, 'checksum'):
            update.unpack(self.zip, self.candidate, '0' * 64)
        for unsafe in ('../app.py', '/etc/panel.env', 'users/other', 'database.db', r'x\..\parent'):
            with self.subTest(name=unsafe), self.assertRaisesRegex(RuntimeError, 'Unsafe'):
                update.unpack(self.zip, self.candidate, self.make_archive(unsafe))
        with self.assertRaisesRegex(RuntimeError, 'checksum'):
            update.unpack(self.zip, self.candidate, self.make_archive(mismatch=True))
        self.assertEqual(list(self.candidate.iterdir()), [])

    def test_pinned_release_references(self):
        params = ['trivox-test', 'a'*64, '123456789012.dkr.ecr.ap-south-1.amazonaws.com/runtime',
                  'sha256:'+'a'*64, 'sha256:'+'b'*64]
        update.validate_inputs(*params)
        for index, value in enumerate(['../bucket', 'main', 'example.com/r', 'latest', 'sha256:bad']):
            with self.assertRaises(RuntimeError):
                update.validate_inputs(*params[:index], value, *params[index+1:])

    def test_failed_backup_restarts_original_without_switching_images(self):
        with patch.object(update, 'output', return_value='old-img'), patch.object(update, 'run') as run, \
                patch.object(update, 'snapshot'), patch.object(update, 'backup', side_effect=RuntimeError('disk full')):
            with self.assertRaisesRegex(RuntimeError, 'disk full'):
                update.activate(self.candidate, ['py', 'node'], 'bucket', self.root)
        self.assertEqual(run.call_args_list, [call('systemctl','stop','trivox'), call('systemctl','start','trivox')])
        self.assertEqual((self.app / 'app.py').read_text(), 'old')

    @unittest.skipUnless(sys.platform == 'linux', 'EC2 directory switch uses Linux symlinks')
    def test_real_directory_activation_and_rollback_after_health_failure(self):
        (self.candidate / 'app.py').write_text('new')
        for path in ('database.db', 'users/website.html', 'etc/panel.env'):
            f = self.root / path
            f.parent.mkdir(exist_ok=True)
            f.write_text('preserve')
        with patch.object(update, 'run') as run, patch.object(update, 'output', side_effect=['original1','original2','py','node']), \
                patch.object(update, 'snapshot', return_value=([],[],[])), patch.object(update, 'backup'), \
                patch.object(update, 'site_check', side_effect=[None,RuntimeError('bad health'),None]):
            update.activate(self.candidate, ['py','node'], 'bucket', self.root)
            self.assertEqual((self.app / 'app.py').read_text(), 'new')
            broken = self.versions / 'bad'
            broken.mkdir()
            with self.assertRaisesRegex(RuntimeError, 'bad health'):
                update.activate(broken, ['failed-python','failed-node'], 'bucket', self.root)
            self.assertEqual(self.app.resolve(), self.candidate)
            self.assertEqual((self.app / 'app.py').read_text(), 'new')
            run.assert_has_calls([call('docker','tag','py',update.TAGS[0]),
                                  call('docker','tag','node',update.TAGS[1]),
                                  call('systemctl','start','trivox')])
        for path in ('database.db', 'users/website.html', 'etc/panel.env'):
            self.assertEqual((self.root / path).read_text(), 'preserve')


if __name__ == '__main__':
    unittest.main()

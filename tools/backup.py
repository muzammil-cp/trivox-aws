"""Consistent database + workspace archive. Stop panel/containers before backup.

Restore only to an empty directory, verify checksums, rebase SQLite workspace
paths, and leave workloads stopped. Never import app.py from this tool.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import tarfile
import tempfile
from contextlib import closing


def digest(path):
    with path.open('rb') as stream:
        result = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
        return result.hexdigest()


def create(data, output):
    data, output = Path(data).resolve(), Path(output).resolve()
    if output.is_relative_to(data):
        raise ValueError('Write archive outside the data directory')
    manifest = {'version': 1, 'data_root': str(data), 'files': {}}
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / 'database.db'
        with closing(sqlite3.connect(f'{(data / "database.db").as_uri()}?mode=ro', uri=True)) as source:
            with closing(sqlite3.connect(snapshot)) as target:
                source.backup(target)
                if target.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                    raise ValueError('Database integrity check failed')
        with tarfile.open(output, 'w:gz') as archive:
            archive.add(snapshot, arcname='database.db')
            manifest['files']['database.db'] = digest(snapshot)
            for folder in ('users', 'user_servers'):
                root = data / folder
                if not root.exists():
                    continue
                for path in sorted(root.rglob('*')):
                    if path.is_symlink():
                        raise ValueError(f'Remove workspace symlinks before backup: {path}')
                    relative = path.relative_to(data).as_posix()
                    if path.is_file():
                        manifest['files'][relative] = digest(path)
                        archive.add(path, arcname=relative, recursive=False)
                    elif path.is_dir():
                        archive.add(path, arcname=relative, recursive=False)
                    else:
                        raise ValueError('Special workspace files cannot be backed up')
            metadata = Path(tmp) / 'manifest.json'
            metadata.write_text(json.dumps(manifest), encoding='utf-8')
            archive.add(metadata, arcname='manifest.json')


def restore(archive_path, destination):
    destination = Path(destination).resolve()
    if destination.exists() and any(destination.iterdir()):
        raise ValueError('Restore destination must be empty')
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, 'r:gz') as archive:
        members = archive.getmembers()
        for member in members:
            name = member.name.replace('\\', '/')
            target = (destination / name).resolve()
            if not target.is_relative_to(destination) or ':' in name or name.startswith('/'):
                raise ValueError('Unsafe archive path')
            if not (member.isfile() or member.isdir()):
                raise ValueError('Archive contains links or special files')
            if name.split('/')[0] not in ('database.db', 'manifest.json', 'users', 'user_servers'):
                raise ValueError('Unexpected archive content')
        # Do not use extractall: reject links above and copy only normal files.
        import shutil
        for member in members:
            target = destination / member.name.replace('\\', '/')
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as src, target.open('wb') as dst:
                    shutil.copyfileobj(src, dst)
    manifest = json.loads((destination / 'manifest.json').read_text(encoding='utf-8'))
    if manifest['version'] != 1:
        raise ValueError('Unsupported backup format')
    for name, checksum in manifest['files'].items():
        path = (destination / name).resolve()
        if not path.is_relative_to(destination) or digest(path) != checksum:
            raise ValueError('Backup checksum validation failed')
    with closing(sqlite3.connect(destination / 'database.db')) as db:
        if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise ValueError('Restored database failed integrity check')
        old_root = manifest['data_root'].replace('\\', '/').rstrip('/') + '/'
        for sid, old in db.execute('SELECT id,server_dir FROM servers').fetchall():
            old = old.replace('\\', '/')
            relative = old[len(old_root):] if old.startswith(old_root) else old
            if relative.split('/')[0] not in ('users', 'user_servers') or '..' in relative.split('/'):
                raise ValueError('Cannot rebase workspace path')
            db.execute('UPDATE servers SET server_dir=?,is_running=0 WHERE id=?',
                       (str(destination / relative), sid))
        if 'resume_on_boot' in {r[1] for r in db.execute('PRAGMA table_info(servers)')}:
            db.execute('UPDATE servers SET resume_on_boot=0')
        db.execute('UPDATE users SET is_running=0')
        db.commit()
    print('Restore verified; all workloads are stopped. Reapply ownership and quotas before use.')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=['create', 'restore'])
    p.add_argument('source')
    p.add_argument('destination')
    a = p.parse_args()
    (create if a.action == 'create' else restore)(a.source, a.destination)

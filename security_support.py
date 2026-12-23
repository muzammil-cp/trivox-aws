"""Small, independently testable security helpers for the panel."""
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import zipfile


def contained(root, candidate):
    """Resolve symlinks and compare path components, never string prefixes."""
    try:
        root = os.path.normcase(os.path.realpath(root))
        candidate = os.path.normcase(os.path.realpath(candidate))
        return os.path.commonpath([root, candidate]) == root
    except (ValueError, OSError, TypeError):
        return False


def workspace_path(root, relative, *, name_only=False):
    """Resolve a workspace-relative name without following links or accepting parent steps."""
    if not isinstance(relative, str) or (name_only and (not relative or '/' in relative)):
        raise ValueError('Invalid file or folder name.')
    path = Path(root)
    if not relative:
        return path
    for part in relative.split('/'):
        if (not part or part.endswith((' ', '.')) or re.search(r'[\x00-\x1f\\<>:"|?*]', part)
                or re.match(r'^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]) *(?:\.|$)', part, re.I)):
            raise ValueError('Invalid file or folder path.')
        path = path / part
        if path.is_symlink() or (hasattr(path, 'is_junction') and path.is_junction()):
            raise ValueError('Linked files and folders are not supported.')
    if not contained(root, path):
        raise ValueError('Path outside the workspace.')
    return path


def move_entries(root, source, destination, names):
    """Check the whole selection before moving anything within one server."""
    if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
        raise ValueError('Select files or folders to move.')
    if len({os.path.normcase(n) for n in names}) != len(names):
        raise ValueError('Duplicate selection.')
    src = workspace_path(root, source)
    dst = workspace_path(root, destination)
    if not src.is_dir() or not dst.is_dir():
        raise FileNotFoundError('The source or destination folder no longer exists.')
    if src.samefile(dst):
        raise ValueError('Choose a different folder.')
    moves = []
    for name in names:
        old = workspace_path(src, name, name_only=True)
        new = workspace_path(dst, name, name_only=True)
        if not old.is_file() and not old.is_dir():
            raise FileNotFoundError(f'Item no longer available: {name}')
        if old.is_dir() and contained(old, dst):
            raise ValueError('A folder cannot be moved into itself or a subfolder.')
        if new.exists():
            raise FileExistsError(f'Already in the destination: {name}. Choose another folder or rename it first.')
        moves.append((old, new))

    moved = []
    try:
        for old, new in moves:
            if os.path.lexists(new):
                raise FileExistsError(f'Already in the destination: {new.name}')
            old.rename(new)
            moved.append((old, new))
    except OSError:
        for old, new in reversed(moved):
            if not os.path.lexists(old):
                new.rename(old)
        raise


class ExistingFiles(FileExistsError):
    """An upload or extraction needs explicit permission to replace files."""


def write_entries(destination, entries, *, overwrite=False):
    """Validate all paths and finish reading all inputs before replacing any files."""
    destination = Path(destination)
    files = {}
    folders = set()
    for relative, writer in entries:
        path = workspace_path(destination, relative)
        if not relative or path in files or (writer is not None and path in folders):
            raise ValueError(f'Duplicate or conflicting path: {relative}')
        parent = path if writer is None else path.parent
        while parent != destination and parent not in folders:
            if parent in files or (parent.exists() and not parent.is_dir()):
                raise ValueError(f'A file blocks the folder {parent.name}.')
            folders.add(parent)
            parent = parent.parent
        if writer is not None:
            if path.exists() and not path.is_file():
                raise ValueError(f'A folder already uses the name {relative}.')
            files[path] = writer
    conflicts = [p for p in files if p.exists()]
    if conflicts and not overwrite:
        first = conflicts[0].relative_to(destination).as_posix()
        raise ExistingFiles(f'{len(conflicts)} existing file(s) would be replaced, including {first}.')

    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.trivox-', dir=destination) as tmp:
        for index, writer in enumerate(files.values()):
            writer(Path(tmp) / str(index))
        for folder in sorted(folders, key=lambda p: len(p.parts)):
            workspace_path(destination, folder.relative_to(destination).as_posix()).mkdir(exist_ok=True)
        for index, path in enumerate(files):
            target = workspace_path(destination, path.relative_to(destination).as_posix())
            if not overwrite and target.exists():
                raise ExistingFiles(f'{target.name} already exists.')
            os.replace(Path(tmp) / str(index), target)
    return len(files)


def safe_extract(archive, destination, max_bytes=500 * 1024 * 1024, *, overwrite=False):
    with zipfile.ZipFile(archive) as z:
        members = z.infolist()
        if len(members) > 10000 or sum(i.file_size for i in members) > max_bytes:
            raise ValueError('Archive exceeds extraction limits')
        entries = []
        for member in members:
            name = member.filename.replace('\\', '/')
            if name.startswith('/') or ':' in name or '..' in name.split('/') or not name:
                raise ValueError('Unsafe archive path')
            if stat.S_ISLNK(member.external_attr >> 16) or member.flag_bits & 1:
                raise ValueError('Links and encrypted ZIP entries are not supported.')
            relative = '/'.join(part for part in name.split('/') if part not in ('', '.'))
            if not relative and name.endswith('/'):
                continue
            if (Path(destination) / relative).absolute() == Path(archive).absolute():
                raise ValueError('The archive cannot replace itself.')

            def extract(target, item=member):
                with z.open(item) as src, target.open('wb') as dst:
                    shutil.copyfileobj(src, dst)
            entries.append((relative, None if name.endswith('/') else extract))
        if not entries:
            raise ValueError('This ZIP archive is empty.')
        return write_entries(destination, entries, overwrite=overwrite)

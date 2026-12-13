"""POSIX durable payload retention before remote side effects."""
import hashlib
import os
from pathlib import Path
import re
import tempfile


def retain(root, source, digest, limit):
    from itr_platform import private_path, sync_directory
    if os.name != 'posix':
        raise ValueError('POSIX retention required')
    if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
        raise ValueError('invalid retention digest')
    root = Path(root)
    private_path(root, directory=True)
    folder = root / 'retained'
    folder.mkdir(mode=0o700, exist_ok=True)
    private_path(folder, directory=True)
    sync_directory(root)
    target = folder / (digest + '.payload')
    def verify(path):
        with path.open('rb') as stream:
            total = 0
            h = hashlib.sha256()
            while chunk := stream.read(24000):
                total += len(chunk)
                if total > limit: raise ValueError('retained payload too large')
                h.update(chunk)
        if not total or h.hexdigest() != digest:
            raise ValueError('retained payload digest mismatch')
    fd, temp = tempfile.mkstemp(dir=folder)
    temp = Path(temp)
    try:
        with os.fdopen(fd, 'wb') as out, Path(source).open('rb') as src:
            total = 0
            h = hashlib.sha256()
            while chunk := src.read(24000):
                total += len(chunk)
                if total > limit: raise ValueError('retained payload too large')
                h.update(chunk)
                out.write(chunk)
            if not total or h.hexdigest() != digest:
                raise ValueError('source digest mismatch')
            out.flush()
            os.fsync(out.fileno())
        try:
            os.link(temp, target)
        except FileExistsError:
            pass
        private_path(target, directory=False)
        verify(target)
        sync_directory(folder)
        return target
    finally:
        temp.unlink()

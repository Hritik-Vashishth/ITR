"""Explicit POSIX terminal adapter. No ambient terminal or input recording."""
import math
import os
import selectors
import signal
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

SCRIPT_LIMIT = 1024 * 1024
DEFAULT_TIMEOUT = 3600


class CaptureHeld(ValueError):
    def __init__(self, reason, code=125):
        super().__init__(reason)
        self.reason, self.code = reason, code


@contextmanager
def script_command(path, shell='/bin/sh'):
    if shell not in ('/bin/sh', '/bin/bash', '/bin/zsh') or not os.access(shell, os.X_OK):
        raise ValueError('unsupported local shell')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise ValueError('expected owner regular script')
        data = src.read(SCRIPT_LIMIT + 1)
    if not 0 < len(data) <= SCRIPT_LIMIT or b'\0' in data:
        raise ValueError('script outside admission bounds')
    # Exact immutable bytes, not reconstructed commands or shell interpolation.
    with tempfile.TemporaryDirectory(prefix='itr-script-') as directory:
        p = Path(directory) / 'script'
        fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        yield [shell, str(p)]


def terminate_group(child):
    # The leader stays unreaped until group cleanup; do not signal a reused PID.
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait()


def capture_bytes(argv, log, emit, *, limit, timeout=DEFAULT_TIMEOUT, started=None):
    if not argv or type(limit) is not int or limit <= 0 or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('invalid capture admission')
    if not all(hasattr(os, name) for name in ("waitid", "WNOWAIT", "WEXITED", "WNOHANG", "P_PID")):
        raise ValueError("bounded capture requires POSIX waitid with WNOWAIT")
    deadline = time.monotonic() + timeout
    received = 0
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, start_new_session=True)
    # Convert terminal interrupt/termination to controlled cleanup. Main-thread CLI only.
    previous = {}
    def interrupted(signum, frame):
        raise CaptureHeld('CAPTURE_INTERRUPTED', 128 + signum)
    try:
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[sig] = signal.signal(sig, interrupted)
        if started is not None:
            started(child.pid)
        with selectors.DefaultSelector() as sel:
            sel.register(child.stdout, selectors.EVENT_READ)
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CaptureHeld('CAPTURE_TIMEOUT', 124)
                for event, _ in sel.select(remaining):
                    data = os.read(event.fd, min(65536, limit-received+1))
                    if not data:
                        sel.unregister(event.fileobj)
                        continue
                    allowed = data[:limit-received]
                    if allowed:
                        log.write(allowed); log.flush(); emit(allowed)
                        received += len(allowed)
                    if len(allowed) != len(data):
                        raise CaptureHeld('CAPTURE_TOO_LARGE')
        # EOF does not imply child completion. Observe exit without reaping the leader.
        while True:
            if time.monotonic() >= deadline:
                raise CaptureHeld('CAPTURE_TIMEOUT', 124)
            info = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if info is not None and info.si_pid:
                break
            time.sleep(.01)
        # This adapter does not admit detached/background work beyond command lifetime.
        terminate_group(child)
        return child.returncode
    finally:
        try:
            if child.returncode is None:
                terminate_group(child)
        finally:
            child.stdout.close()
            for sig, handler in previous.items():
                signal.signal(sig, handler)

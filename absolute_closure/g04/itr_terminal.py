"""Explicit POSIX terminal adapter. No ambient terminal or input recording."""
import ctypes
import math
import os
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from functools import lru_cache

SCRIPT_LIMIT = 1024 * 1024
DEFAULT_TIMEOUT = 3600
CLEANUP_TIMEOUT = 2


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


def leader_exited(pid):
    info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    return info is not None and info.si_pid == pid


@lru_cache(maxsize=1)
def darwin_group_reader():
    # Public libproc API and PROC_PGRP_ONLY from <sys/proc_info.h>.
    lib = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
    read = lib.proc_listpids
    read.argtypes = (ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_int)
    read.restype = ctypes.c_int
    return read


def darwin_group_members(pgid):
    read = darwin_group_reader()
    for capacity in (64, 256, 1024, 4096, 16384):
        pids = (ctypes.c_int * capacity)()
        size = ctypes.sizeof(pids)
        ctypes.set_errno(0)
        count = read(2, pgid, pids, size)
        error = ctypes.get_errno()
        if error:
            raise OSError(error, 'Darwin process group inventory failed')
        if count < 0 or count % ctypes.sizeof(ctypes.c_int):
            break
        if count < size:
            members = pids[:count // ctypes.sizeof(ctypes.c_int)]
            if any(pid <= 0 for pid in members):
                break
            return set(members)
    raise RuntimeError('Incomplete Darwin process group inventory')


def terminate_group(child):
    pid = child.pid
    # waitid proves child ownership, even before exit. Keep the leader unreaped
    # until the last group lookup or signal so its PGID cannot be reused.
    if child.returncode is not None:
        raise ChildProcessError('Capture leader already reaped')
    leader_exited(pid)
    darwin = sys.platform == 'darwin'
    try:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            # Darwin may report EPERM for a group containing only our zombie.
            if not (darwin and leader_exited(pid) and darwin_group_members(pid) == {pid}):
                raise
        if darwin:
            deadline = time.monotonic() + CLEANUP_TIMEOUT
            while not (leader_exited(pid) and darwin_group_members(pid) == {pid}):
                if time.monotonic() >= deadline:
                    raise RuntimeError('Darwin capture group cleanup unconfirmed')
                time.sleep(.01)
    except BaseException as failure:
        # Group state is unresolved. Reap the owned leader if possible, without
        # another group signal or a signal after ownership has been lost.
        try:
            if not leader_exited(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            child.wait(timeout=CLEANUP_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as reap_failure:
            failure.add_note('Capture leader reaping: ' + type(reap_failure).__name__)
        raise
    child.wait(timeout=CLEANUP_TIMEOUT)


def group_rss(pgid):
    """Sample same-group RSS in bytes; not a hard cap or escaped-tree isolation."""
    if sys.platform not in ('darwin', 'linux'):
        raise ValueError('RSS inventory unsupported')
    # Fixed command, no shell, no PID selection based on untrusted output.
    raw = subprocess.check_output(['/bin/ps', '-axo', 'pgid=,rss='], timeout=.5)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError('RSS inventory too large')
    total = 0
    for line in raw.splitlines():
        group, rss = map(int, line.split())
        if group == pgid:
            if rss < 0:
                raise ValueError('invalid RSS')
            total += rss * 1024
    return total


def capture_bytes(argv, log, emit, *, limit, timeout=DEFAULT_TIMEOUT, started=None, authorized=None, rss_limit=None, cgroup_root=None, hard_memory_limit=None, pids_limit=128):
    if not argv or type(limit) is not int or limit <= 0 or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('invalid capture admission')
    if not all(hasattr(os, name) for name in ("waitid", "WNOWAIT", "WEXITED", "WNOHANG", "P_PID")):
        raise ValueError("bounded capture requires POSIX waitid with WNOWAIT")
    if authorized is not None and not callable(authorized):
        raise ValueError('invalid authorization callback')
    if rss_limit is not None and (type(rss_limit) is not int or rss_limit <= 0):
        raise ValueError('invalid sampled RSS limit')
    if (cgroup_root is None) != (hard_memory_limit is None):
        raise CaptureHeld('CGROUP_REQUIRES_DELEGATION_AND_MEMORY_LIMIT')
    strict = cgroup_root is not None
    if strict and authorized is None:
        raise CaptureHeld('CGROUP_REQUIRES_LIVE_AUTHORIZATION')
    scope = None
    child = None
    def check(pid=None):
        if authorized is not None:
            try:
                allowed = authorized() is True
            except Exception:
                allowed = False
            if not allowed:
                raise CaptureHeld('CAPTURE_AUTHORIZATION_REVOKED')
        if pid is not None and rss_limit is not None:
            try:
                rss = group_rss(pid)
            except Exception as exc:
                raise CaptureHeld('CAPTURE_RSS_UNAVAILABLE') from exc
            if rss > rss_limit:
                raise CaptureHeld('CAPTURE_RSS_LIMIT')
        if scope is not None:
            try:
                scope.check()
            except (ValueError, OSError, KeyError) as exc:
                raise CaptureHeld(str(exc) if str(exc).startswith('CGROUP_') else 'CGROUP_STATUS_UNAVAILABLE') from exc
    check()
    deadline = time.monotonic() + timeout
    received = 0
    # Convert terminal interrupt/termination to controlled cleanup. Main-thread CLI only.
    previous = {}
    cleaning = False
    cleanup_signal = None
    def interrupted(signum, frame):
        nonlocal cleanup_signal
        if cleaning:
            if cleanup_signal is None:
                cleanup_signal = signum
            return
        raise CaptureHeld('CAPTURE_INTERRUPTED', 128 + signum)
    primary = None
    try:
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[sig] = signal.signal(sig, interrupted)
        if strict:
            import itr_cgroup
            try:
                scope = itr_cgroup.Scope(cgroup_root, hard_memory_limit, pids_limit)
                def allowed():
                    try:
                        return authorized() is True
                    except Exception:
                        return False
                child = scope.spawn(argv, allowed)
            except (itr_cgroup.IsolationHeld, OSError, KeyError) as exc:
                reason = str(exc) if isinstance(exc, itr_cgroup.IsolationHeld) else 'CGROUP_CAPABILITY_UNAVAILABLE'
                held=CaptureHeld(reason)
                for note in getattr(exc,'__notes__',()):
                    held.add_note(note)
                    if note.startswith('CGROUP_SETUP_CLEANUP_UNRESOLVED'):
                        held.cleanup_failure=note
                raise held from exc
        else:
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, start_new_session=True)
        if started is not None:
            started(child.pid)
        with selectors.DefaultSelector() as sel:
            sel.register(child.stdout, selectors.EVENT_READ)
            while sel.get_map():
                check(child.pid)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CaptureHeld('CAPTURE_TIMEOUT', 124)
                for event, _ in sel.select(min(remaining, .05) if authorized is not None or rss_limit is not None else remaining):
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
            check(child.pid)
            if time.monotonic() >= deadline:
                raise CaptureHeld('CAPTURE_TIMEOUT', 124)
            if leader_exited(child.pid):
                break
            time.sleep(.01)
        check(child.pid)
        # This adapter does not admit detached/background work beyond command lifetime.
    except BaseException as failure:
        primary = failure
        raise
    finally:
        cleaning = True
        try:
            if scope is not None:
                scope.close(timeout=CLEANUP_TIMEOUT)
            elif child is not None:
                terminate_group(child)
        except BaseException as cleanup:
            detail = type(cleanup).__name__
            if primary is None:
                held = (CaptureHeld('CAPTURE_CLEANUP_UNRESOLVED') if cleanup_signal is None
                        else CaptureHeld('CAPTURE_INTERRUPTED', 128 + cleanup_signal))
                held.cleanup_failure = detail
                raise held from cleanup
            primary.cleanup_failure = detail
            primary.add_note('Capture group cleanup unresolved: ' + detail)
        finally:
            owned_child = child if child is not None else scope.child if scope is not None else None
            if owned_child is not None:
                owned_child.stdout.close()
            for sig, handler in previous.items():
                signal.signal(sig, handler)
    if cleanup_signal is not None:
        raise CaptureHeld('CAPTURE_INTERRUPTED', 128 + cleanup_signal)
    if scope is not None and scope.memory_exceeded:
        raise CaptureHeld('CGROUP_MEMORY_LIMIT')
    return child.returncode

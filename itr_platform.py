"""Platform-specific security boundary. Unsupported checks fail closed."""
import os
import stat
import subprocess
from pathlib import Path
from contextlib import contextmanager

def _windows_acl(path):
    # Windows chmod is not an ACL check. Inspect the actual DACL via native Windows PowerShell.
    root = os.environ.get("SystemRoot")
    if not root or not Path(root).is_absolute():
        raise ValueError("Windows system directory unavailable")
    exe = Path(root) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = r"""
$ErrorActionPreference = 'Stop'
$p = $env:ITR_ACL_CHECK_PATH
$item = Get-Item -LiteralPath $p -Force
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 2 }
$acl = Get-Acl -LiteralPath $p
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
if ($owner -ne $me) { exit 3 }
$allowed = @($me, 'S-1-5-18', 'S-1-5-32-544')
$rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
foreach ($r in $rules) {
  if ($r.AccessControlType -eq 'Allow' -and $allowed -notcontains $r.IdentityReference.Value) { exit 4 }
}
# Reject a null DACL (which allows everyone).
$raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.Sddl)
if ($null -eq $raw.DiscretionaryAcl) { exit 5 }
exit 0
"""
    env = dict(os.environ, ITR_ACL_CHECK_PATH=str(Path(path).absolute()))
    try:
        subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", script],
                       env=env, capture_output=True, check=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Windows private ACL check failed; use an owner-private directory") from exc

def private_path(path, *, directory):
    meta = Path(path).lstat()
    predicate = stat.S_ISDIR if directory else stat.S_ISREG
    if not predicate(meta.st_mode):
        raise ValueError("private path has unexpected type")
    if os.name == "nt":
        _windows_acl(path)
    elif os.name == "posix":
        if meta.st_uid != os.getuid() or meta.st_mode & 0o077:
            raise ValueError("private path must be owner-only")
    else:
        raise ValueError("private storage unavailable on this platform")
    return meta

@contextmanager
def exclusive_lock(path):
    # Lock file is persistent; closing its descriptor releases the OS lock.
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "r+b") as lock:
        if os.name == "posix":
            meta = os.fstat(lock.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid():
                raise ValueError("lock must be an owner-owned regular file")
            # Older versions created empty lock files with the default umask.
            os.fchmod(lock.fileno(), 0o600)
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif os.name == "nt":
            private_path(path, directory=False)
            import msvcrt
            lock.seek(0)
            try:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise BlockingIOError("transfer lock held or unavailable") from exc
        else:
            raise ValueError("locking unavailable on this platform")
        yield

def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    elif os.name != "nt":
        raise ValueError("directory synchronization unavailable")
    # Windows: file flush + replace, no portable directory fsync guarantee.

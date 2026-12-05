"""Optional security controls; standard library only. No automatic key export."""
import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path

PATTERNS = {
    "github_token": rb"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})",
    "aws_access_key": rb"(?:AKIA|ASIA)[A-Z0-9]{16}",
    "private_key": rb"-----BEGIN (?:[A-Z0-9 ]{0,40})PRIVATE KEY-----",
    "bearer": rb"(?i:authorization[ \t]*:[ \t]*bearer[ \t]+)[A-Za-z0-9._~+/=-]{12,}",
    "openai_key": rb"sk-(?:proj-)?[A-Za-z0-9_-]{20,}",
}
OVERLAP = 512

def screen(stream):
    """Return rule names only. Caller controls review. Does not promise DLP."""
    hits = set()
    carry = b""
    while chunk := stream.read(24000):
        window = carry + chunk
        for label, pattern in PATTERNS.items():
            if re.search(pattern, window):
                hits.add(label)
        carry = window[-OVERLAP:]
    return sorted(hits)

def read_key(path):
    # Fail closed on symlinks, non-regular files and overly broad permissions.
    from itr_platform import private_path
    path = Path(path).expanduser()
    if os.name == "nt":
        private_path(path, directory=False)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as f:
        meta = os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or (os.name == "posix" and (meta.st_uid != os.getuid() or meta.st_mode & 0o077)):
            raise ValueError("key must be an owner-only regular file")
        if os.name == "nt":
            private_path(path, directory=False)
            current = path.stat()
            if (current.st_dev, current.st_ino) != (meta.st_dev, meta.st_ino):
                raise ValueError("key changed during open")
        key = f.read(4097)
    if not 32 <= len(key) <= 4096:
        raise ValueError("key must contain 32 to 4096 bytes of secret material")
    return key

def canonical(repo, issue, cid, receipt):
    if type(issue) is not int or issue < 1 or type(cid) is not int or cid < 1:
        raise ValueError("invalid receipt location")
    return json.dumps({"domain": "ITR-RECEIPT-HMAC-SHA256/1",
        "repo": repo.lower(), "issue": issue, "comment": cid,
        "receipt": receipt}, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def authenticate(repo, issue, cid, receipt, key):
    return hmac.new(key, canonical(repo, issue, cid, receipt), hashlib.sha256).hexdigest()

def verify(repo, issue, cid, receipt, key, tag):
    expected = authenticate(repo, issue, cid, receipt, key)
    if not isinstance(tag, str) or not tag.isascii() or not hmac.compare_digest(expected, tag):
        raise ValueError("receipt authentication failed")
    return True

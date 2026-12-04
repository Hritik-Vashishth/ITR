"""Optional authenticated ITR/2 envelopes using standard-library HMAC-SHA256."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import stat

def tag(key, message):
    if len(key) != 32:
        raise ValueError("expected a 32-byte authentication key")
    return hmac.new(key, b"ITR authentication v2\x00" + message, hashlib.sha256).hexdigest()

def keygen(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(secrets.token_bytes(32))

def load_key(path):
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "getuid"):
        raise ValueError("key-file protection requires a supported POSIX system")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("key must be an owner-only regular file")
        key = f.read(33)
    if len(key) != 32:
        raise ValueError("expected a 32-byte authentication key")
    return key

def authenticated_envelope(data, key):
    body = ("ITR/2\nSHA256: " + hashlib.sha256(data).hexdigest()
            + "\nBASE64: " + base64.b64encode(data).decode("ascii"))
    return body + "\nHMAC-SHA256: " + tag(key, body.encode("ascii"))

def authenticated_unpack(body, key):
    parts = body.split("\n")
    if len(parts) != 4 or parts[0] != "ITR/2" or not re.fullmatch(r"HMAC-SHA256: [0-9a-f]{64}", parts[3]):
        raise ValueError("authenticated ITR/2 envelope required")
    message = "\n".join(parts[:3])
    if not hmac.compare_digest(tag(key, message.encode("ascii")), parts[3][13:]):
        raise ValueError("authentication failed")
    if not re.fullmatch(r"SHA256: [0-9a-f]{64}", parts[1]) or not parts[2].startswith("BASE64: "):
        raise ValueError("invalid authenticated envelope")
    data = base64.b64decode(parts[2][8:], validate=True)
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), parts[1][8:]):
        raise ValueError("hash mismatch")
    return data

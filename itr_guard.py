"""Local authenticated custody and bounded subprocess admission (POSIX)."""
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import stat
import subprocess
import time
import datetime as dt

MAX_OUTPUT = 32 * 1024 * 1024
MAX_METADATA = 65536
TTL = 600
GRAMMAR = re.compile(r'ITR/REQUEST 2\n(list|snapshot ([0-9a-f]{32}))')
ROUTE = re.compile(r'[A-Za-z0-9-]+/[A-Za-z0-9_.-]+#[1-9][0-9]*')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def strict(raw):
    need(len(raw) <= MAX_METADATA, 'metadata exceeds limit')
    def pairs(items):
        result = {}
        for k, v in items:
            need(k not in result, 'duplicate metadata key')
            result[k] = v
        return result
    def constant(value):
        raise ValueError('nonfinite metadata')
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    except RecursionError as exc:
        raise ValueError('metadata nesting') from exc


def valid_request(c, auth, dest, now):
    try:
        if not isinstance(c, dict) or type(c.get('id')) is not int or not 0 < c['id'] < 2**63:
            return False
        user = c.get('user')
        if not isinstance(user, dict) or type(user.get('id')) is not int or user['id'] != auth['id']:
            return False
        if not isinstance(user.get('login'), str) or user['login'].lower() != auth['login'].lower():
            return False
        if not isinstance(dest, str) or not ROUTE.fullmatch(dest):
            return False
        if not isinstance(c.get('issue_url'), str) or c['issue_url'].lower() != ('https://api.github.com/repos/' + dest.replace('#', '/issues/')).lower():
            return False
        if not isinstance(c.get('body'), str) or len(c['body']) > 64 or not GRAMMAR.fullmatch(c['body']):
            return False
        if c.get('created_at') != c.get('updated_at'):
            return False
        created = dt.datetime.strptime(c['created_at'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc).timestamp()
        return math.isfinite(now) and math.isfinite(auth['enabled_at']) and created >= auth['enabled_at'] and 0 <= now-created <= TTL
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return False


def binding(c, dest):
    return hashlib.sha256(canonical(dict(destination=dest.lower(), id=c['id'], author=c['user']['id'], login=c['user']['login'].lower(), body=c['body'], created=c['created_at'], updated=c['updated_at']))).hexdigest()


def key_at(root, create=False):
    p = Path(root) / 'guard.key'
    if create and not p.exists():
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(secrets.token_bytes(32)); f.flush(); os.fsync(f.fileno())
        fd = os.open(root, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077 and s.st_nlink == 1, 'unsafe guard key')
        key = f.read(33)
    need(len(key) == 32, 'invalid guard key size')
    return key


def seal(key, domain, value):
    need(domain in ('policy', 'response'), 'unknown custody domain')
    return dict(value=value, tag=hmac.new(key, canonical(['ITR-LOCAL-CUSTODY/1', domain, value]), hashlib.sha256).hexdigest())


def open_seal(key, domain, record):
    need(isinstance(record, dict) and set(record) == {'value', 'tag'}, 'invalid sealed record')
    tag = record['tag']
    expected = seal(key, domain, record['value'])['tag']
    need(isinstance(tag, str) and tag.isascii() and hmac.compare_digest(tag, expected), 'local custody authentication failed')
    return record['value']


def policy(auth, routes):
    destinations = sorted(set(routes.values()))
    need(0 < len(destinations) <= 64 and all(ROUTE.fullmatch(x) for x in destinations), 'invalid authorized destinations')
    need(type(auth['id']) is int and 0 < auth['id'] < 2**63 and isinstance(auth['login'], str) and bool(auth['login']), 'invalid requester')
    return dict(id=auth['id'], login=auth['login'].lower(), enabled_at=auth['enabled_at'], destinations=destinations)


def admit_policy(key, record, auth, routes):
    pinned = open_seal(key, 'policy', record)
    need(pinned == policy(auth, routes), 'authorization changed; explicit fortification required')
    return pinned


def response_claim(c, dest, raw):
    return dict(request=binding(c, dest), response_sha256=hashlib.sha256(raw).hexdigest())


def bounded_run(argv, timeout=45, limit=MAX_OUTPUT):
    """Bound combined pipe bytes and elapsed time; never return partial output."""
    need(type(limit) is int and limit > 0 and timeout > 0, 'invalid process limits')
    deadline = time.monotonic() + timeout
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(child.stdout, selectors.EVENT_READ, True)
                sel.register(child.stderr, selectors.EVENT_READ, False)
                result = bytearray(); total = 0
                while sel.get_map():
                    remaining = deadline-time.monotonic()
                    if remaining <= 0: raise subprocess.TimeoutExpired(argv[0], timeout)
                    events = sel.select(remaining)
                    for event, _ in events:
                        data = os.read(event.fd, min(65536, limit-total+1))
                        if not data:
                            sel.unregister(event.fileobj); continue
                        total += len(data)
                        need(total <= limit, 'subprocess output exceeds limit')
                        if event.data: result.extend(data)
                remaining = deadline-time.monotonic()
                if remaining <= 0: raise subprocess.TimeoutExpired(argv[0], timeout)
                code = child.wait(timeout=remaining)
                if code: raise subprocess.CalledProcessError(code, [argv[0]])
                return bytes(result)
        finally:
            if child.poll() is None: child.kill(); child.wait()

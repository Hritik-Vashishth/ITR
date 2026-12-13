"""Experimental relay primitives. Synthetic data only; no production transport hooks."""
import base64
from collections import OrderedDict, deque
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import struct
import time
import zlib

try:
    from compression import zstd
except ImportError:
    zstd = None

MAX = 1024 * 1024
CHUNK = 24000


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def scope(value):
    need(isinstance(value, str) and re.fullmatch(r'[a-z0-9-]+/[a-z0-9_.-]+#[1-9][0-9]{0,9}', value) is not None
         and value.split('/')[1].split('#')[0] not in ('.', '..') and len(value) <= 128, 'invalid scope')
    return value


class ConditionalRead:
    """Bounded, freshly authorized read cache; caller must supply authenticated GET."""
    def __init__(self, entries=8):
        need(type(entries) is int and 1 <= entries <= 64, 'invalid cache capacity')
        self.entries = entries
        self.cache = OrderedDict()

    def get(self, actor, destination, resource, authorize, fetch):
        scope(destination)
        need(type(actor) is int and actor > 0 and isinstance(resource, str) and 0 < len(resource) <= 256, 'invalid read identity')
        key = (actor, destination, resource)
        old = self.cache.pop(key, None)
        need(authorize(actor, destination, resource) is True, 'read authorization denied')
        status, etag, body = fetch(actor, destination, resource, old[0] if old else None)
        if status == 304:
            need(old is not None and etag == old[0] and body == b'', 'unbound not-modified response')
            value = old
        else:
            need(status == 200 and isinstance(body, bytes) and len(body) <= CHUNK and isinstance(etag, str)
                 and 0 < len(etag) <= 256, 'invalid read response')
            value = (etag, body)
        self.cache[key] = value
        if len(self.cache) > self.entries:
            self.cache.popitem(last=False)
        return value[1]


def pack_part(data, policy):
    """Compare actual compact part envelope sizes, never emit an experimental wire record."""
    need(isinstance(data, bytes) and 0 < len(data) <= CHUNK, 'part bound')
    fields = dict(index=1, previous=None, sha256=sha(data), transfer='0'*64)
    def body(codec, packed):
        value = dict(fields, base64=base64.b64encode(packed).decode('ascii'))
        if codec != 'raw': value['codec'] = codec
        return b'ITR/2 PART\n' + canonical(value)
    raw = body('raw', data)
    if policy == 'raw': return raw
    if policy == 'sample':
        if len(data) >= 4096:
            starts = (0, (len(data)-1024)//2, len(data)-1024)
            if all(len(zlib.compress(data[i:i+1024], 1)) >= 1000 for i in starts):
                return raw
        policy = 'zlib6'
    if policy in ('zlib1', 'zlib3', 'zlib6', 'zlib9'):
        alt = body('zlib', zlib.compress(data, int(policy[-1])))
    elif policy in ('zstd1', 'zstd3', 'zstd6') and zstd is not None:
        alt = body('zstd', zstd.compress(data, level=int(policy[-1])))
    else:
        raise ValueError('unsupported research codec')
    return min((raw, alt), key=len)


def unpack_part(body, expected, digest):
    need(isinstance(body, bytes) and len(body) <= 65536 and type(expected) is int and 0 < expected <= CHUNK, 'record bound')
    header, raw = body.split(b'\n', 1)
    need(header == b'ITR/2 PART', 'header mismatch')
    q = json.loads(raw)
    need(canonical(q) == raw and q['sha256'] == digest and q['index'] == 1 and q['previous'] is None and q['transfer'] == '0'*64, 'manifest mismatch')
    data = base64.b64decode(q['base64'], validate=True)
    need(len(data) <= CHUNK, 'packed bound')
    codec = q.get('codec', 'raw')
    if codec == 'zlib':
        d = zlib.decompressobj(); data = d.decompress(data, expected+1)
        need(d.eof and not d.unused_data and not d.unconsumed_tail, 'invalid compressed stream')
    elif codec == 'zstd' and zstd is not None:
        d = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 20})
        data = d.decompress(data, max_length=expected+1)
        need(d.eof and not d.unused_data, 'invalid compressed frame')
    else:
        need(codec == 'raw', 'unknown codec')
    need(len(data) == expected and sha(data) == digest, 'part integrity')
    return data


def schedule(jobs, quantum):
    """Finite workload DRR over serial operation costs; never perform network writes."""
    need(type(quantum) is int and 1 <= quantum <= CHUNK and 0 < len(jobs) <= 64, 'scheduler bound')
    queues = {}
    for route, costs in jobs.items():
        scope(route)
        need(0 < len(costs) <= 4096 and all(type(c) is int and 0 < c <= CHUNK for c in costs), 'cost bound')
        queues[route] = deque(costs)
    active = deque(queues); credit = dict.fromkeys(queues, 0)
    while active:
        route = active.popleft(); credit[route] += quantum
        while queues[route] and queues[route][0] <= credit[route]:
            cost = queues[route].popleft(); credit[route] -= cost
            yield route, cost
        if queues[route]: active.append(route)


class LabQueue:
    """Disposable private SQLite queue; no sender, no migration, no production records."""
    def __init__(self, path, capacity=MAX, items=1024):
        path = Path(path)
        need(type(capacity) is int and 0 < capacity <= 16*MAX and type(items) is int and 0 < items <= 4096, 'queue bound')
        st = path.parent.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077, 'unsafe queue directory')
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        except FileExistsError: pass
        st = path.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1 and not st.st_mode & 0o077, 'unsafe queue file')
        self.capacity, self.items = capacity, items
        self.db = sqlite3.connect(path, timeout=2, isolation_level=None)
        self.db.execute('PRAGMA journal_mode=DELETE')
        self.db.execute('PRAGMA synchronous=EXTRA')
        self.db.execute('CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, route TEXT NOT NULL, digest TEXT NOT NULL, data BLOB NOT NULL, state TEXT NOT NULL)')

    def close(self): self.db.close()

    def add(self, route, data):
        scope(route); need(isinstance(data, bytes) and 0 < len(data) <= MAX, 'message bound')
        digest = sha(data); key = sha(canonical([route, digest]))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT route,digest,data FROM jobs WHERE id=?', (key,)).fetchone()
            if row:
                need(row == (route, digest, data), 'identity collision')
            else:
                count, size = self.db.execute('SELECT count(*),coalesce(sum(length(data)),0) FROM jobs').fetchone()
                need(count < self.items and size+len(data) <= self.capacity, 'queue backpressure')
                self.db.execute('INSERT INTO jobs VALUES (?,?,?,?,?)', (key,route,digest,data,'QUEUED'))
            self.db.commit()
        except BaseException:
            self.db.rollback(); raise
        return key

    def start(self, key):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT route,digest,data,state FROM jobs WHERE id=?', (key,)).fetchone()
            need(row and row[3] == 'QUEUED' and sha(row[2]) == row[1] and sha(canonical([row[0],row[1]])) == key, 'not eligible')
            self.db.execute("UPDATE jobs SET state='SENDING' WHERE id=?", (key,)); self.db.commit()
        except BaseException:
            self.db.rollback(); raise
        return row[:3]

    def recover(self):
        # Caller must establish quiescence; fixture has no live worker.
        return self.db.execute("UPDATE jobs SET state='HELD' WHERE state='SENDING'").rowcount

    def ack(self, key, route, readback):
        scope(route); need(isinstance(readback, bytes) and 0 < len(readback) <= MAX, 'readback bound')
        digest = sha(readback); need(sha(canonical([route,digest])) == key, 'ack identity mismatch')
        cur = self.db.execute("UPDATE jobs SET state='VERIFIED' WHERE id=? AND route=? AND digest=? AND data=? AND state IN ('SENDING','HELD','VERIFIED')", (key,route,digest,readback))
        need(cur.rowcount == 1, 'ack not eligible')

    def state(self, key):
        row = self.db.execute('SELECT state FROM jobs WHERE id=?', (key,)).fetchone()
        return row[0] if row else None


def append_delta(route, base, final):
    scope(route)
    need(isinstance(base, bytes) and isinstance(final, bytes) and 0 < len(base) < len(final) <= MAX and final.startswith(base), 'not an append delta')
    return canonical(dict(route=route, base=sha(base), final=sha(final), size=len(final), tail=base64.b64encode(final[len(base):]).decode('ascii')))


def apply_delta(route, base, delta, trusted_base, trusted_final):
    scope(route); need(isinstance(base, bytes) and 0 < len(base) <= MAX and isinstance(delta, bytes) and len(delta) <= 2*MAX, 'delta bound')
    q = json.loads(delta)
    need(canonical(q) == delta and q['route'] == route and q['base'] == trusted_base == sha(base) and q['final'] == trusted_final, 'delta binding')
    need(type(q['size']) is int and len(base) < q['size'] <= MAX, 'delta size')
    tail = base64.b64decode(q['tail'], validate=True)
    need(len(tail) == q['size']-len(base), 'delta tail size')
    final = base+tail; need(sha(final) == trusted_final, 'delta integrity')
    return final


HEADER = struct.Struct('!4sHI32s')


def frame(route, data):
    route_bytes = scope(route).encode('ascii')
    need(isinstance(data, bytes) and 0 < len(data) <= MAX, 'frame bound')
    return HEADER.pack(b'ITRL',len(route_bytes),len(data),hashlib.sha256(data).digest())+route_bytes+data


def read_frame(sock, allowed, timeout=2):
    """Connected socket fixture only; caller owns authenticated channel. No listener."""
    need(0 < timeout <= 10, 'frame deadline')
    deadline = time.monotonic()+timeout
    prior = sock.gettimeout()
    def exact(size):
        out = bytearray()
        while len(out) < size:
            remaining = deadline-time.monotonic(); need(remaining > 0, 'frame timeout')
            sock.settimeout(remaining); data = sock.recv(min(65536,size-len(out)))
            need(data, 'truncated frame'); out.extend(data)
        return bytes(out)
    try:
        magic, nr, nd, digest = HEADER.unpack(exact(HEADER.size))
        need(magic == b'ITRL' and 0 < nr <= 128 and 0 < nd <= MAX, 'frame header')
        route = scope(exact(nr).decode('ascii')); need(route in allowed, 'route denied')
        data = exact(nd); need(hashlib.sha256(data).digest() == digest, 'frame digest')
        return route, data
    finally:
        sock.settimeout(prior)

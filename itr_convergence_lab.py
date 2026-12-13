"""Isolated research primitives; synthetic fixtures only."""
import hmac, zlib
from collections import deque
from itr_relay_lab import scope, need, MAX, canonical, sha

class Session:
    """Serial injected provider; never obtains credentials or opens sockets."""
    def __init__(self, factory, authorize):
        self.factory, self.authorize = factory, authorize
        self.connection = self.identity = None
    def close(self):
        c,self.connection=self.connection,None
        self.identity=None
        if c is not None: c.close()
    def read(self, actor, route, resource):
        scope(route)
        need(type(actor) is int and actor>0 and isinstance(resource,str) and 0<len(resource)<=256,'identity')
        try:
            need(self.authorize(actor,route,resource) is True,'authorization')
            if self.identity != (actor,route):
                self.close()
                self.connection=self.factory(actor,route)
                self.identity=(actor,route)
            value=self.connection.read(resource)
            need(isinstance(value,bytes) and len(value)<=MAX,'response bound')
            return value
        except BaseException:
            self.close()
            raise

def negotiate(local, remote):
    """Requires authenticated offers; no implicit fallback."""
    need(all(type(x) is tuple and 0<len(x)<=3 and len(set(x))==len(x) and set(x)<= {'raw','zlib','zlib-dict'} for x in (local,remote)), 'offer')
    for codec in ('zlib-dict','zlib','raw'):
        if codec in local and codec in remote: return codec
    raise ValueError('no common codec')

def dictionary(route, data, trusted_digest):
    scope(route)
    need(isinstance(data,bytes) and 0<len(data)<=32768 and sha(data)==trusted_digest,'dictionary custody')
    return (route,trusted_digest,data)

def encode(route, data, codec, custody=None):
    scope(route); need(isinstance(data,bytes) and 0<len(data)<=MAX,'data bound')
    if codec=='raw': return data
    if codec=='zlib': return zlib.compress(data)
    need(codec=='zlib-dict' and custody is not None and custody[0]==route,'dictionary scope')
    dictionary(route,custody[2],custody[1])
    c=zlib.compressobj(zdict=custody[2]); return c.compress(data)+c.flush()

def decode(route, packed, codec, size, digest, custody=None):
    scope(route)
    need(isinstance(packed,bytes) and len(packed)<=MAX+65536 and type(size) is int and 0<size<=MAX,'decode bound')
    if codec=='raw': data=packed
    else:
        if codec=='zlib': d=zlib.decompressobj()
        else:
            need(codec=='zlib-dict' and custody is not None and custody[0]==route,'dictionary scope')
            dictionary(route,custody[2],custody[1]); d=zlib.decompressobj(zdict=custody[2])
        data=d.decompress(packed,size+1)
        need(d.eof and not d.unused_data and not d.unconsumed_tail,'stream')
    need(len(data)==size and sha(data)==digest,'integrity')
    return data

class Fair:
    """Bounded dynamic deficit scheduler, serial dispatch, externally gated routes."""
    def __init__(self, quantum=1024):
        need(type(quantum) is int and 1<=quantum<=24000,'quantum')
        self.quantum=quantum; self.active=deque(); self.queues={}; self.credit={}; self.count=0
    def add(self, route, job, cost):
        scope(route); need(type(cost) is int and 0<cost<=24000 and self.count<4096,'backpressure')
        if route not in self.queues:
            need(len(self.queues)<64,'route limit')
            self.queues[route]=deque(); self.credit[route]=0; self.active.append(route)
        self.queues[route].append((job,cost)); self.count+=1
    def next(self, eligible):
        for _ in range(len(self.active)):
            route=self.active[0]; allowed=eligible(route)
            self.active.rotate(-1); q=self.queues[route]
            if not allowed: continue
            self.credit[route]=min(48000,self.credit[route]+self.quantum)
            job,cost=q[0]
            if cost>self.credit[route]: continue
            q.popleft(); self.credit[route]-=cost; self.count-=1
            if not q:
                self.active.pop(); del self.queues[route]; del self.credit[route]
            return route,job,cost
        return None

def batch(db, rows, capacity=4096):
    """Atomic bounded fixture batch; caller owns private SQLite connection."""
    need(type(capacity) is int and 0<capacity<=4096 and 0<len(rows)<=256,'batch bound')
    db.execute('BEGIN IMMEDIATE')
    try:
        for route,data in rows:
            scope(route); need(isinstance(data,bytes) and 0<len(data)<=24000,'message')
            key=sha(canonical([route,sha(data)]))
            old=db.execute('SELECT route,data FROM messages WHERE id=?',(key,)).fetchone()
            if old is None:
                need(db.execute('SELECT count(*) FROM messages').fetchone()[0]<capacity,'capacity')
                db.execute('INSERT INTO messages VALUES (?,?,?)',(key,route,data))
            else: need(old==(route,data),'identity')
        db.commit()
    except BaseException:
        db.rollback(); raise

def checkpoint(key, route, sequence, previous, digest):
    """Standard HMAC-SHA256; external key custody and trusted monotonic anchor required."""
    scope(route)
    need(isinstance(key,bytes) and len(key)>=32 and type(sequence) is int and 0<=sequence<2**64,'checkpoint')
    need(all(isinstance(x,str) and len(x)==64 and all(c in '0123456789abcdef' for c in x) for x in (previous,digest)),'digest')
    return hmac.digest(key,b'ITR-LAB-CHECKPOINT-2\x00'+canonical([route,sequence,previous,digest]),'sha256')

def verify(key,route,sequence,previous,digest,tag,expected_sequence,expected_previous):
    return sequence==expected_sequence and previous==expected_previous and hmac.compare_digest(checkpoint(key,route,sequence,previous,digest),tag)

def message(route,data):
    scope(route); need(isinstance(data,bytes) and 0<len(data)<=MAX,'message')
    return sha(canonical([route,sha(data)])),route,data

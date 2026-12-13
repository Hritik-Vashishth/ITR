"""Operation III: isolated synthetic experiments. Never imported by production ITR."""
import hashlib, hmac, json, os, pathlib, random, sqlite3, struct, subprocess, sys, tempfile, time, unittest, zlib

MAX = 65536
A, B = 'owner/alpha#1', 'owner/beta#2'
def sha(b): return hashlib.sha256(b).digest()
def require(ok):
    if not ok: raise ValueError('invalid research input')
def canonical(*v): return json.dumps(v, separators=(',', ':')).encode()
def scope(route): require(route in (A, B))

class Reader:
    """Serial read-only fixture; retry one transient read, reauthorize every attempt."""
    def __init__(self, factory, auth): self.factory, self.auth, self.conn, self.identity = factory, auth, None, None
    def close(self):
        conn, self.conn = self.conn, None
        self.identity = None
        if conn is not None: conn.close()
    def read(self, actor, route, resource):
        for attempt in range(2):
            try:
                scope(route); require(type(actor) is int and actor > 0 and isinstance(resource, str) and 0 < len(resource) <= 256)
                require(self.auth(actor, route, resource) is True)
                if self.identity != (actor, route):
                    self.close(); self.conn = self.factory(actor, route); self.identity = (actor, route)
                try: data = self.conn.read(resource)
                except TimeoutError:
                    self.close()
                    if attempt == 0: continue
                    raise
                require(type(data) is bytes and len(data) <= MAX)
                return data
            except BaseException:
                self.close(); raise

def frame(data, adaptive=True):
    require(type(data) is bytes and 0 < len(data) <= MAX)
    codec, body = 0, data
    if adaptive and len(data) >= 256:
        packed = zlib.compress(data)
        if len(data) - len(packed) >= 32: codec, body = 1, packed
    return struct.pack('>BI', codec, len(data)) + sha(data) + body

def unpack(wire):
    require(type(wire) is bytes and 37 < len(wire) <= MAX + 37)
    codec, size = struct.unpack('>BI', wire[:5]); require(codec in (0, 1) and 0 < size <= MAX)
    body = wire[37:]
    if codec:
        d = zlib.decompressobj(); body = d.decompress(body, size + 1)
        require(d.eof and not d.unused_data and not d.unconsumed_tail)
    require(len(body) == size and hmac.compare_digest(sha(body), wire[5:37]))
    return body

def identity(route, data):
    scope(route); require(type(data) is bytes and 0 < len(data) <= MAX)
    return sha(canonical(route, sha(data).hex())).hex()

class Store:
    """Single-writer SQLite fixture. Content-addressed, not distinct identical events."""
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute('PRAGMA journal_mode=DELETE'); self.db.execute('PRAGMA synchronous=EXTRA')
        self.db.execute('CREATE TABLE IF NOT EXISTS q(id TEXT PRIMARY KEY, route TEXT, data BLOB, ack INTEGER NOT NULL DEFAULT 0)')
    def close(self): self.db.close()
    def put(self, route, data):
        key = identity(route, data)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old = self.db.execute('SELECT route,data FROM q WHERE id=?', (key,)).fetchone()
            if old is None:
                require(self.db.execute('SELECT count(*) FROM q').fetchone()[0] < 4096)
                self.db.execute('INSERT INTO q(id,route,data) VALUES(?,?,?)', (key,route,data))
            else: require(old == (route,data))
            self.db.commit()
        except BaseException: self.db.rollback(); raise
        return key
    def receipt(self, key):
        row = self.db.execute('SELECT route,data FROM q WHERE id=?', (key,)).fetchone()
        require(row is not None and identity(*row) == key)
        return (key, row[0], sha(row[1]).hex())
    def ack(self, key, receipt):
        require(self.receipt(key) == receipt)
        self.db.execute('UPDATE q SET ack=1 WHERE id=?', (key,))
    def pending(self): return self.db.execute('SELECT id,route,data FROM q WHERE ack=0 ORDER BY rowid').fetchall()

def reconcile(local, remote):
    for key, route, data in local.pending():
        require(identity(route,data) == key)
        require(remote.put(route,data) == key)
        local.ack(key,remote.receipt(key))

def checkpoint(key, route, seq, prev, digest):
    scope(route); require(type(key) is bytes and len(key) == 32 and type(seq) is int and 0 <= seq < 2**64)
    require(all(type(x) is bytes and len(x) == 32 for x in (prev,digest)))
    return hmac.digest(key,b'ITR-III\0'+canonical(route,seq,prev.hex(),digest.hex()),'sha256')
def verify(key, route, seq, prev, digest, tag, anchor):
    return (seq,prev) == anchor and hmac.compare_digest(checkpoint(key,route,seq,prev,digest),tag)

class Tests(unittest.TestCase):
    def test_session_events(self):
        events=[]; allowed=[True]; fail=[True]
        class Conn:
            def read(self,r):
                events.append(('read',r))
                if r=='fault' and fail.pop(): raise TimeoutError()
                return r.encode()
            def close(self): events.append(('close',))
        def factory(a,r): events.append(('open',a,r)); return Conn()
        def auth(a,r,x): events.append(('auth',a,r,x)); return allowed[0]
        reader=Reader(factory,auth)
        for i in range(513): self.assertEqual(reader.read(1,A,str(i)),str(i).encode())
        fail[:]=[False,True]; self.assertEqual(reader.read(1,A,'fault'),b'fault')
        self.assertEqual(reader.read(2,B,'change'),b'change')
        allowed[0]=False
        with self.assertRaises(ValueError): reader.read(2,B,'denied')
        self.assertEqual([sum(e[0]==k for e in events) for k in ('auth','read','open','close')],[517,516,3,3])
        self.assertIsNone(reader.conn)
        print('SESSION',json.dumps({'auth':517,'reads':516,'opens':3,'closes':3}))
    def test_retry_bound(self):
        attempts=[]; closed=[]
        class Conn:
            def read(self,r): attempts.append(r); raise TimeoutError()
            def close(self): closed.append(1)
        r=Reader(lambda *_:Conn(),lambda *_:True)
        with self.assertRaises(TimeoutError): r.read(1,A,'x')
        self.assertEqual((len(attempts),len(closed)),(2,2)); self.assertIsNone(r.conn)
    def test_revoked_retry(self):
        events=[]
        class Conn:
            def read(self,r): events.append('read'); raise TimeoutError()
            def close(self): events.append('close')
        def auth(*_): events.append('auth'); return events.count('auth') == 1
        r=Reader(lambda *_:Conn(),auth)
        with self.assertRaises(ValueError): r.read(1,A,'x')
        self.assertEqual(events,['auth','read','close','auth']); self.assertIsNone(r.conn)
    def test_codec_cohort(self):
        rng=random.Random(331); raw=adaptive=chosen=0; timings=[]
        for i in range(768):
            data=rng.randbytes(64+i%4096) if i%2 else (b'relay event '+str(i).encode())*(1+i%200)
            baseline=frame(data,False); t=time.perf_counter_ns(); candidate=frame(data); restored=unpack(candidate); timings.append(time.perf_counter_ns()-t)
            self.assertEqual(restored,data); self.assertLessEqual(len(candidate),len(baseline)); raw+=len(baseline); adaptive+=len(candidate); chosen+=candidate[0]
        self.assertGreater(chosen,0); self.assertLess(chosen,768)
        print('CODEC',json.dumps({'samples':768,'raw_frame_bytes':raw,'adaptive_frame_bytes':adaptive,'compressed':chosen,'p95_ns':sorted(timings)[729]}))
    def test_codec_mutations(self):
        w=frame(b'a'*2048)
        for bad in (w[:-1],w+b'x',bytes([3])+w[1:],w[:5]+bytes([w[5]^1])+w[6:],w[:1]+struct.pack('>I',1)+w[5:]):
            with self.assertRaises((ValueError,zlib.error)): unpack(bad)
    def test_durable_lost_ack(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); local=Store(p/'local'); remote=Store(p/'remote')
            expected=set()
            for i in range(129):
                route=A if i%2 else B; data=str(i).encode()
                oracle=hashlib.sha256(json.dumps([route,hashlib.sha256(data).hexdigest()],separators=(',', ':')).encode()).hexdigest()
                self.assertEqual(local.put(route,data),oracle); expected.add(oracle)
            key,route,data=local.pending()[0]; local.close(); remote.close()
            # A fresh process exits without acknowledging its committed remote row.
            child=subprocess.run([sys.executable,'-B',__file__,'--crash',str(p/'remote'),route,data.hex()],capture_output=True,timeout=20)
            self.assertEqual(child.returncode,73)
            local=Store(p/'local'); remote=Store(p/'remote')
            self.assertEqual(len(local.pending()),129)
            self.assertEqual(remote.db.execute('SELECT count(*) FROM q').fetchone()[0],1)
            with self.assertRaises(ValueError): local.ack(key,(key,B if route==A else A,sha(data).hex()))
            reconcile(local,remote); reconcile(local,remote)
            self.assertEqual(local.pending(),[])
            actual={r[0] for r in remote.db.execute('SELECT id FROM q')}; self.assertEqual(actual,expected)
            self.assertEqual(remote.db.execute('SELECT count(*) FROM q').fetchone()[0],129)
            local.close(); remote.close(); local=Store(p/'local'); self.assertEqual(local.pending(),[]); local.close()
            print('RECOVERY',json.dumps({'identities':129,'duplicate_rows':0,'pending_after_restart':0,'child_exit':73}))
    def test_checkpoint_mutations(self):
        key=b'\x19'*32; prev=bytes(32)
        for seq in range(257):
            digest=sha(str(seq).encode()); tag=checkpoint(key,A,seq,prev,digest)
            self.assertTrue(verify(key,A,seq,prev,digest,tag,(seq,prev)))
            for route,anchor,t in ((B,(seq,prev),tag),(A,(seq+1,prev),tag),(A,(seq,prev),bytes([tag[0]^1])+tag[1:])):
                self.assertFalse(verify(key,route,seq,prev,digest,t,anchor))
            prev=sha(tag)
        print('CHECKPOINT',json.dumps({'valid':257,'rejected_mutations':771,'external_anchor_required':True}))

if __name__=='__main__':
    if len(sys.argv)==5 and sys.argv[1]=='--crash':
        store=Store(sys.argv[2]); store.put(sys.argv[3],bytes.fromhex(sys.argv[4])); os._exit(73)
    unittest.main(verbosity=2)

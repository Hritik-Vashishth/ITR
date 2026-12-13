"""Fresh synthetic qualification; no historical benchmark replay."""
import unittest, random, sqlite3, tempfile, time, statistics, json, pathlib, os
import itr_convergence_lab as c
from itr_relay_lab import sha
A,B='owner/alpha#1','owner/beta#2'
class Tests(unittest.TestCase):
    def test_sessions(self):
        opened=[]; closed=[]; auth=[]
        class Conn:
            def read(self,r): return r.encode()
            def close(self): closed.append(1)
        def factory(*a): opened.append(a); return Conn()
        def authorize(*a): auth.append(a); return a[2]!='deny'
        s=c.Session(factory,authorize)
        for i in range(2048): self.assertEqual(s.read(1,A,str(i)),str(i).encode())
        self.assertEqual(len(opened),1)
        s.read(2,A,'x'); s.read(2,B,'x')
        with self.assertRaises(ValueError): s.read(2,B,'deny')
        self.assertEqual((len(opened),len(closed),len(auth)),(3,3,2052))
    def test_codec(self):
        rng=random.Random(277); dictionary=b'event status route sequence submitted '*500
        custody=c.dictionary(A,dictionary,sha(dictionary))
        totals={k:0 for k in ('raw','zlib','zlib-dict')}
        times={k:[] for k in totals}
        for i in range(1024):
            data=(b'event status route sequence submitted '+str(i).encode()) if i%2 else rng.randbytes(128+i%512)
            for k in totals:
                t=time.perf_counter_ns(); packed=c.encode(A,data,k,custody)
                self.assertEqual(c.decode(A,packed,k,len(data),sha(data),custody),data)
                times[k].append(time.perf_counter_ns()-t); totals[k]+=len(packed)
        print('CODECS',json.dumps({'bytes':totals,'p95_ns':{k:sorted(v)[972] for k,v in times.items()},'observations':3072,'dictionary_fixture':'fixed synthetic, not trained'}))
        self.assertEqual(c.negotiate(('raw','zlib'),('zlib',)),'zlib')
        with self.assertRaises(ValueError): c.negotiate(('raw',),('zlib',))
        with self.assertRaises(ValueError): c.encode(B,b'x','zlib-dict',custody)
        with self.assertRaises(ValueError): c.dictionary(A,dictionary,'0'*64)
        packed=c.encode(A,b'x'*1000,'zlib')
        for bad,size in ((packed+b'x',1000),(packed,1)):
            with self.assertRaises(ValueError): c.decode(A,bad,'zlib',size,sha(b'x'*1000))
    def test_dynamic(self):
        f=c.Fair(1024); expected=[]; observed=[]
        for i in range(2048):
            route=A if i%3 else B; cost=1+i%24000
            f.add(route,i,cost); expected.append((route,i,cost))
            got=f.next(lambda r:r!=B or i%7==0)
            if got: observed.append(got)
        for i in range(100000):
            if not f.count: break
            got=f.next(lambda r:True)
            if got: observed.append(got)
        self.assertEqual(f.count,0)
        for r in (A,B): self.assertEqual([x for x in expected if x[0]==r],[x for x in observed if x[0]==r])
        print('SCHEDULE',json.dumps({'operations':len(observed),'cost':sum(x[2] for x in observed),'unit':'synthetic byte cost'}))
    def test_transactions(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'queue'; db=sqlite3.connect(p,isolation_level=None)
            db.execute('PRAGMA journal_mode=DELETE'); db.execute('PRAGMA synchronous=EXTRA')
            db.execute('CREATE TABLE messages(id TEXT PRIMARY KEY, route TEXT, data BLOB)')
            times=[]
            for i in range(16):
                rows=[(A,str(j).encode()) for j in range(i*128,(i+1)*128)]
                t=time.perf_counter_ns(); c.batch(db,rows); times.append(time.perf_counter_ns()-t)
            with self.assertRaises(ValueError): c.batch(db,[(A,b'new'),(B,b'')])
            db.close(); db=sqlite3.connect(p)
            self.assertEqual(db.execute('SELECT count(*) FROM messages').fetchone()[0],2048)
            self.assertIsNone(db.execute('SELECT id FROM messages WHERE data=?',(b'new',)).fetchone())
            db.close()
            print('BATCH',json.dumps({'rows':2048,'transactions':16,'median_ns':statistics.median(times),'rollback':True}))
    def test_checkpoint(self):
        key=b'x'*32; previous='0'*64
        for i in range(2048):
            digest=sha(str(i).encode()); tag=c.checkpoint(key,A,i,previous,digest)
            self.assertTrue(c.verify(key,A,i,previous,digest,tag,i,previous))
            self.assertFalse(c.verify(key,B,i,previous,digest,tag,i,previous))
            self.assertFalse(c.verify(key,A,i,previous,digest,tag,i+1,previous))
            self.assertFalse(c.verify(key,A,i,previous,digest,bytes([tag[0]^1])+tag[1:],i,previous))
            previous=sha(tag)
    def test_identity(self):
        for i in range(2048):
            data=str(i).encode(); k,r,d=c.message(A,data)
            packed=c.encode(A,d,'zlib')
            restored=c.decode(A,packed,'zlib',len(d),sha(d))
            self.assertEqual(c.message(r,restored),(k,r,d))
            self.assertNotEqual(c.message(B,d)[0],k)
if __name__=='__main__': unittest.main(verbosity=2)

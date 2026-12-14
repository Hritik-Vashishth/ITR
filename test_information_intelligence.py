"""Phase III isolated synthetic information qualification; no production wire changes."""
import bz2, contextlib, hashlib, itertools, json, os, pathlib, random, sqlite3, struct, subprocess, sys, tempfile, unittest, zlib

CAP=65536
H=struct.Struct('!4sBII32s32s')
def sha(x): return hashlib.sha256(x).digest()
def emit(k,v): print(k,json.dumps(v,sort_keys=True),flush=True)
def payloads():
    r=random.Random(7692141334)
    for i in range(1000):
        k=i%5; n=r.randrange(0,8193)
        if k==0: data=r.randbytes(n)
        elif k==1: data=(b'event=verified;status=ready\n'*400)[:n]
        elif k==2: data=(r.randbytes(16)*600)[:n]
        elif k==3: data=(json.dumps({'id':i,'status':'held','value':i%13},sort_keys=True).encode()*300)[:n]
        else: data=(b'\xe2\x82\xac\xe6\xbc\xa2\xe5\xad\x97'*1000)[:n]
        yield i,k,data

def encode(data,route,codec=None):
    if len(data)>CAP: raise ValueError('cap')
    arms=[data,zlib.compress(data,6),bz2.compress(data,1)]
    k=min(range(3),key=lambda i:(len(arms[i]),i)) if codec is None else codec
    b=arms[k]; return H.pack(b'ITI3',k,len(data),len(b),sha(route),sha(data))+b

def decode(frame,route):
    if not H.size<=len(frame)<=H.size+CAP: raise ValueError('frame size')
    magic,k,n,m,r,d=H.unpack_from(frame); b=frame[H.size:]
    if magic!=b'ITI3' or k>2 or n>CAP or m!=len(b) or m>CAP or r!=sha(route): raise ValueError('header')
    if k==0: data=b
    else:
        try:
            dec=zlib.decompressobj() if k==1 else bz2.BZ2Decompressor()
            data=dec.decompress(b,n+1)
            if not dec.eof or dec.unused_data or (k==1 and dec.unconsumed_tail): raise ValueError('stream')
        except (OSError,EOFError,zlib.error) as e: raise ValueError('codec') from e
    if len(data)!=n or sha(data)!=d: raise ValueError('payload')
    return data

def parts(frame,route):
    ident=sha(sha(route)+sha(frame)); chunks=[frame[i:i+512] for i in range(0,len(frame),512)]
    return [(ident,i,len(chunks),sha(b),b) for i,b in enumerate(chunks)]
def assemble(rows,route):
    if not rows or len(rows)>130: raise ValueError('count')
    ident=rows[0][0]; out=bytearray()
    for i,(t,j,n,d,b) in enumerate(rows):
        if t!=ident or j!=i or n!=len(rows) or not 0<len(b)<=512 or (i<n-1 and len(b)!=512) or sha(b)!=d: raise ValueError('part')
        if len(out)+len(b)>H.size+CAP: raise ValueError('cap')
        out.extend(b)
    if sha(sha(route)+sha(out))!=ident: raise ValueError('identity')
    return decode(bytes(out),route)

def decide(auth,fresh,budget,unknown,conflict,regime,quality,holdout):
    if not auth: return 'DENY'
    if not fresh or not budget or unknown or conflict: return 'HOLD'
    return 'REUSE' if regime and quality and holdout else 'BASELINE'

def db(path,mode):
    d=sqlite3.connect(path); d.execute('PRAGMA journal_mode='+mode); d.execute('PRAGMA synchronous=FULL'); d.execute('CREATE TABLE IF NOT EXISTS state(id TEXT PRIMARY KEY, digest TEXT)'); d.commit(); return d

def crash(local,remote,mode,stage):
    with contextlib.closing(db(local,mode)) as l,contextlib.closing(db(remote,mode)) as r:
        l.execute('INSERT INTO state VALUES(?,?)',('intent','expected'))
        if stage==0: os._exit(73)
        l.commit()
        if stage==1: os._exit(73)
        r.execute('INSERT INTO state VALUES(?,?)',('effect','expected'))
        if stage==2: os._exit(73)
        r.commit()
        if stage==3: os._exit(73)
        l.execute('INSERT INTO state VALUES(?,?)',('ack','expected')); l.commit(); os._exit(73)

def recover(l,r):
    with l:
        a=dict(l.execute('SELECT * FROM state')); b=dict(r.execute('SELECT * FROM state'))
        if a.get('intent')!='expected': return 'NO_INTENT' if not a and not b else 'HELD_CONFLICT'
        if b.get('effect')!='expected': return 'HELD_UNKNOWN' if not b and 'ack' not in a else 'HELD_CONFLICT'
        if 'ack' in a: return 'ALREADY_ACKED' if a['ack']=='expected' else 'HELD_CONFLICT'
        l.execute('INSERT INTO state VALUES(?,?)',('ack','expected')); return 'ACKED'

class Tests(unittest.TestCase):
    def test_representation(self):
        counts=[0]*3; totals=[0]*4; census=hashlib.sha256(); strata=[[0,0,0] for _ in range(5)]
        for i,k,data in payloads():
            route=b'fixture/A'; frames=[encode(data,route,j) for j in range(3)]; chosen=encode(data,route); c=chosen[4]; counts[c]+=1; strata[k][c]+=1
            self.assertEqual(len(chosen),min(map(len,frames))); self.assertEqual(decode(chosen,route),data)
            for j,f in enumerate(frames):
                totals[j]+=len(f)
                if len(f)<=H.size+CAP: self.assertEqual(decode(f,route),data)
            totals[3]+=len(chosen); census.update(sha(data))
        emit('REPRESENTATION_III',dict(counts=counts,frame_bytes=totals,strata=strata,corpus_sha256=census.hexdigest(),payloads=1000,codec_candidates=3000))
    def test_integrity(self):
        rejected=0; multi=0; route=b'fixture/B'
        for i,k,data in payloads():
            r=route+bytes([i%2]); frame=encode(data,r); rows=parts(frame,r); self.assertEqual(assemble(rows,r),data)
            bad=[(rows,r+b'!'),(rows+rows[-1:],r),([],r)]
            a=list(rows[0]); a[3]=b'bad'; bad.append(([tuple(a)]+rows[1:],r))
            if len(rows)>1: multi+=1; bad.extend([(rows[::-1],r),(rows[:-1],r)])
            for rr,rt in bad:
                with self.assertRaises(ValueError): assemble(rr,rt)
                rejected+=1
            for f in (frame[:-1],frame+b'x',b'FAIL'+frame[4:],frame[:5]+struct.pack('!I',CAP+1)+frame[9:]):
                with self.assertRaises(ValueError): decode(f,r)
                rejected+=1
        for k,b in [(1,zlib.compress(b'x'*(CAP+1))),(2,bz2.compress(b'x'*(CAP+1)))]:
            with self.assertRaises(ValueError): decode(H.pack(b'ITI3',k,CAP,len(b),sha(route),sha(b''))+b,route)
            rejected+=1
        emit('INTEGRITY_III',dict(roundtrips=1000,multipart=multi,rejected=rejected,cap=CAP,header=H.size))
    def test_decisions(self):
        counts={}; rows=[]
        for bits in itertools.product((False,True),repeat=8):
            # independent priority oracle: enumerate admissible bit masks.
            mask=sum(int(b)<<i for i,b in enumerate(bits)); allowed={7,39,71,103,135,167,199,231}
            want='DENY' if mask%2==0 else ('REUSE' if mask==231 else 'BASELINE') if mask in allowed else 'HOLD'
            got=decide(*bits); self.assertEqual(got,want); counts[got]=counts.get(got,0)+1; rows.append([mask,got])
        emit('DECISIONS_III',dict(counts=counts,rows=rows))
    def test_recovery(self):
        rows=[]
        with tempfile.TemporaryDirectory() as d:
            for mode in ('DELETE','WAL'):
                for i in range(50):
                    shard=os.environ.get('ITR_III_SHARD')
                    if shard is not None and (i//10)!=int(shard): continue
                    p=pathlib.Path(d)/(mode+str(i)); p.mkdir(); l=p/'l'; r=p/'r'; stage=i%5
                    x=subprocess.run([sys.executable,'-B',__file__,'--crash',str(l),str(r),mode,str(stage)],timeout=10); self.assertEqual(x.returncode,73)
                    with contextlib.closing(db(l,mode)) as a,contextlib.closing(db(r,mode)) as b:
                        got=recover(a,b); want=['NO_INTENT','HELD_UNKNOWN','HELD_UNKNOWN','ACKED','ALREADY_ACKED'][stage]; self.assertEqual(got,want)
                        self.assertEqual(recover(a,b),'ALREADY_ACKED' if stage>=3 else want)
                        self.assertEqual(b.execute('SELECT count(*) FROM state').fetchone()[0],int(stage>=3))
                        self.assertEqual(a.execute('PRAGMA integrity_check').fetchone()[0],'ok'); self.assertEqual(b.execute('PRAGMA integrity_check').fetchone()[0],'ok')
                        rows.append([mode,i,stage,x.returncode,got]); emit('RECOVERY_CASE',rows[-1])
        emit('RECOVERY_III',dict(rows=rows,automatic_remote_retries=0,independent_external_witness=False))

if __name__=='__main__':
    if len(sys.argv)==6 and sys.argv[1]=='--crash': crash(*sys.argv[2:5],int(sys.argv[5])); sys.exit(99)
    unittest.main(verbosity=2)

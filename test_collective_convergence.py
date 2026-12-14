"""Opt-in integrated research candidate; only owned local synthetic projects."""
import base64, contextlib, hashlib, hmac, json, os, pathlib, random, shutil, socket, sqlite3, struct, subprocess, sys, tempfile, threading, time, unittest
from test_information_intelligence import encode, parts, assemble, decide
from test_platform_sovereignty import certs, receive, make_key, sign, check, KEYS
from test_lifecycle_resolution import root, proof, verify

PROJECTS=('JDX','Foundry','RIP','OMNOMITY')
LIMIT=32768

def wire(x): return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def sha(x): return hashlib.sha256(x).hexdigest()
def emit(k,v): print(k,json.dumps(v,sort_keys=True),flush=True)
def negotiate(protocol): return 'CANDIDATE' if protocol=='ITI3' else 'DELEGATE_UNCHANGED' if protocol in ('ITR/1','ITR/2') else 'HELD_PROTOCOL'
def route_bytes(project,route): return wire([project,route])
def identity(project,route,serial,digest): return sha(wire([project,route,serial,digest]))
def slot(project,route,serial): return sha(wire([project,route,serial]))
def auth_key(project,route): return hmac.digest(KEYS[route],project.encode(),'sha256')

def frame_rows(data,project,route):
    r=route_bytes(project,route); f=encode(data,r)
    return [[t.hex(),i,n,d.hex(),base64.b64encode(b).decode()] for t,i,n,d,b in parts(f,r)]

def unpack_rows(rows,project,route):
    if not isinstance(rows,list) or not 1<=len(rows)<=130: raise ValueError('rows')
    return assemble([(bytes.fromhex(t),i,n,bytes.fromhex(d),base64.b64decode(b,validate=True)) for t,i,n,d,b in rows],route_bytes(project,route))

def packet(obj,key):
    b=wire(obj)
    if len(b)>LIMIT: raise ValueError('limit')
    return struct.pack('!I',len(b))+hmac.digest(key,b,'sha256')+b

def read(s,key):
    deadline=time.monotonic()+2; n=struct.unpack('!I',receive(s,deadline,4))[0]
    if n>LIMIT: raise ValueError('size')
    mac=receive(s,deadline,32); b=receive(s,deadline,n)
    if not hmac.compare_digest(mac,hmac.digest(key,b,'sha256')): raise ValueError('auth')
    return json.loads(b)

def database(path):
    d=sqlite3.connect(path,timeout=5); assert d.execute('PRAGMA journal_mode=WAL').fetchone()[0]=='wal'; d.execute('PRAGMA synchronous=FULL'); d.execute('CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY,digest TEXT NOT NULL,state TEXT NOT NULL, payload BLOB, slot TEXT NOT NULL UNIQUE)'); d.commit(); return d

class Relay:
    def __init__(self,p,contexts):
        self.sender=p/'sender'; self.receiver=p/'receiver'; self.ctx=contexts; self.posts=0; self.reads=0; self.errors=[]
        for path in (self.sender,self.receiver):
            with contextlib.closing(database(path)): pass
    def lookup(self,ident):
        with contextlib.closing(database(self.receiver)) as d: return d.execute('SELECT digest FROM records WHERE id=?',(ident,)).fetchone()
    def dispatch(self,project,route,obj,mode='normal',wrong_key=False):
        key=auth_key(project,route); a,b=socket.socketpair(); a.settimeout(3); b.settimeout(3); errors=[]
        def server(s):
            q=read(s,key)
            if q['project']!=project or q['route']!=route: raise ValueError('context')
            ident=q['id']; digest=q['digest']
            if ident!=identity(project,route,q['serial'],digest): raise ValueError('identity')
            if q['op']=='GET':
                row=self.lookup(ident); s.sendall(packet([ident,row[0] if row else None],key)); return
            if q['op']!='POST': raise ValueError('op')
            data=unpack_rows(q['parts'],project,route)
            if sha(data)!=digest: raise ValueError('payload')
            if mode=='before': return
            with contextlib.closing(database(self.receiver)) as d, d:
                d.execute('BEGIN IMMEDIATE'); prior=d.execute('SELECT id FROM records WHERE slot=?',(slot(project,route,q['serial']),)).fetchone()
                if prior is not None and prior[0]!=ident: raise ValueError('slot conflict')
                d.execute('INSERT OR IGNORE INTO records VALUES(?,?,?,?,?)',(ident,sha(b'conflicting') if mode=='conflict' else digest,'EFFECT',b'conflicting' if mode=='conflict' else data,slot(project,route,q['serial'])))
            if mode in ('after','conflict'): return
            row=self.lookup(ident); s.sendall(packet([ident,row[0]],key))
        def serve():
            try:
                with a:
                    if route=='tls':
                        with self.ctx[0].wrap_socket(a,server_side=True) as t: server(t)
                    else: server(a)
            except (OSError,ValueError,EOFError,KeyError,TypeError) as e: errors.append(type(e).__name__)
        t=threading.Thread(target=serve); t.start()
        try:
            with b:
                def client(s):
                    s.sendall(packet(obj,b'wrong' if wrong_key else key)); return read(s,key)
                if route=='tls':
                    with self.ctx[1].wrap_socket(b,server_hostname='localhost') as c: return client(c)
                return client(b)
        except (OSError,ValueError,EOFError): return None
        finally:
            t.join(5); assert not t.is_alive(); self.errors.extend(errors)
    def transfer(self,project,route,serial,data,flags=(True,True,True,False,False,False,False,False),mode='normal'):
        if project not in PROJECTS or route not in KEYS: return 'HELD_CONTEXT'
        if not isinstance(data,bytes) or len(data)>8192: return 'HELD_SIZE'
        decision=decide(*flags)
        if decision in ('DENY','HOLD'): return decision
        digest=sha(data); ident=identity(project,route,serial,digest)
        with contextlib.closing(database(self.sender)) as d,d:
            d.execute('BEGIN IMMEDIATE'); old=d.execute('SELECT digest,state FROM records WHERE slot=?',(slot(project,route,serial),)).fetchone()
            if old is not None and old[0]!=digest: return 'HELD_CONFLICT'
            if old is None: d.execute('INSERT INTO records VALUES(?,?,?,?,?)',(ident,digest,'INTENT',None,slot(project,route,serial)))
        if old is not None and old[1]=='ACKED': return 'ALREADY_ACKED'
        q=dict(project=project,route=route,serial=serial,id=ident,digest=digest,op='GET')
        if old is None:
            self.posts+=1; self.dispatch(project,route,dict(q,op='POST',parts=frame_rows(data,project,route)),mode)
        self.reads+=1; result=self.dispatch(project,route,q)
        if result!=[ident,digest]: return 'HELD_UNKNOWN' if result is None or result==[ident,None] else 'HELD_CONFLICT'
        with contextlib.closing(database(self.sender)) as d,d: d.execute('UPDATE records SET state=? WHERE id=?',('ACKED',ident))
        return 'ACKED'

PRODUCER = """import json, pathlib, resource, sys
resource.setrlimit(resource.RLIMIT_FSIZE,(4096,4096))
before=resource.getrusage(resource.RUSAGE_SELF)
resource.setrlimit(resource.RLIMIT_CPU,(4,5))
assert resource.getrlimit(resource.RLIMIT_CPU)==(4,5)
assert resource.getrlimit(resource.RLIMIT_FSIZE)==(4096,4096)
print(json.dumps({'prelimit_cpu_seconds':before.ru_utime+before.ru_stime,'cpu_limit':[4,5],'file_limit':[4096,4096]}),flush=True)
pathlib.Path(sys.argv[2]).write_bytes(json.dumps(dict(project=sys.argv[1],fixture='synthetic',version=1),sort_keys=True,separators=(',',':')).encode())
"""

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.p=pathlib.Path(self.tmp.name); self.exe=shutil.which('openssl'); self.assertIsNotNone(self.exe)
    def test_architecture(self):
        protocols=[negotiate(x) for x in ('ITI3','ITR/1','ITR/2','unknown')]; self.assertEqual(protocols,['CANDIDATE','DELEGATE_UNCHANGED','DELEGATE_UNCHANGED','HELD_PROTOCOL']); rows=[]; relay=Relay(self.p,certs(self.p,self.exe))
        for project in PROJECTS:
            path=self.p/project; r=subprocess.run([sys.executable,'-B','-c',PRODUCER,project,str(path)],timeout=8,capture_output=True); self.assertEqual(r.returncode,0); data=path.read_bytes(); self.assertEqual(json.loads(data)['project'],project); self.assertLessEqual(len(data),4096); self.assertEqual(relay.transfer(project,'unix',0,data),'ACKED'); rows.append([project,r.returncode,len(data),sha(data),'ACKED',json.loads(r.stdout)]); emit('PRODUCER_V',rows[-1])
        emit('ARCHITECTURE_V',dict(protocols=protocols,producers=rows,legacy_execution=False,windows='NOT_EXECUTED'))
    def test_cognition(self):
        relay=Relay(self.p,certs(self.p,self.exe)); rows=[]
        for project in PROJECTS:
            for i,flags in enumerate([(False,True,True,False,False,True,True,True),(True,False,True,False,False,True,True,True),(True,True,False,False,False,True,True,True),(True,True,True,True,False,True,True,True),(True,True,True,False,True,True,True,True)]):
                got=relay.transfer(project,'unix',i,b'held',flags); self.assertEqual(got,'DENY' if i==0 else 'HOLD'); rows.append([project,i,got])
        self.assertEqual(relay.transfer('unknown','unix',0,b'held'),'HELD_CONTEXT'); self.assertEqual(relay.transfer('JDX','unknown',0,b'held'),'HELD_CONTEXT'); self.assertEqual(relay.transfer('JDX','unix',0,b'x'*8193),'HELD_SIZE'); self.assertEqual((relay.posts,relay.reads),(0,0)); emit('COGNITION_V',dict(rows=rows,posts=0,reads=0,extra_controls=['HELD_CONTEXT','HELD_CONTEXT','HELD_SIZE'],adaptive_reuse='NOT_ENABLED'))
    def test_custody(self):
        relay=Relay(self.p,certs(self.p,self.exe)); private,public=make_key(self.p,'witness',self.exe); rows=[]
        for project in PROJECTS:
            leaves=[]
            for i in range(9):
                data=wire([project,i]); self.assertEqual(relay.transfer(project,'unix',i,data),'ACKED'); ident=identity(project,'unix',i,sha(data)); row=relay.lookup(ident); self.assertEqual(row,(sha(data),)); leaves.append(wire([ident,row[0]]))
            old=root(leaves[:4]); new=root(leaves); p=proof(4,leaves); record=['fixture','a',5,old.hex(),new.hex()]; pin=['a',4,old.hex()]; sig=sign(self.p,self.exe,private,record); keys={'a':public}
            self.assertTrue(verify(4,9,old,new,p)); self.assertEqual(check(self.p,self.exe,pin,record,sig,keys),'VERIFIED'); self.assertFalse(verify(4,9,old,new,p[:-1])); self.assertEqual(check(self.p,self.exe,pin,[*record[:4],sha(b'changed')],sig,keys),'HELD_SIGNATURE'); self.assertEqual(check(self.p,self.exe,['a',5,new.hex()],record,sig,keys),'HELD_CONTEXT'); self.assertEqual(check(self.p,self.exe,pin,record,sig,keys),'VERIFIED')
            rows.append(dict(project=project,old=old.hex(),new=new.hex(),proof_nodes=len(p),signature_bytes=len(sig),old_pin_replay='VERIFIED'))
        emit('CUSTODY_V',dict(rows=rows,local_receipts=36,external_anchor=False))
    def test_operations(self):
        relay=Relay(self.p,certs(self.p,self.exe)); rng=random.Random(7696908220); rows=[]; selected=os.environ.get('ITR_V_PROJECT'); self.assertTrue(selected is None or selected in PROJECTS)
        for project in PROJECTS:
            for route in ('unix','tls'):
                total=0; corpus=hashlib.sha256()
                for i in range(125):
                    data=rng.randbytes(i%512) if i%2 else (wire([project,i])*24); corpus.update(hashlib.sha256(data).digest()); total+=len(data)
                    if selected is not None and project!=selected: continue
                    self.assertEqual(relay.transfer(project,route,i,data),'ACKED')
                    ident=identity(project,route,i,sha(data))
                    with contextlib.closing(database(relay.receiver)) as d: self.assertEqual(d.execute('SELECT payload FROM records WHERE id=?',(ident,)).fetchone()[0],data)
                if selected is not None and project!=selected: continue
                rows.append([project,route,125,total,corpus.hexdigest()]); emit('PROJECT_V',rows[-1])
        n=1000 if selected is None else 250; self.assertEqual(relay.posts,n); self.assertEqual(relay.reads,n)
        if selected not in (None,'JDX'):
            with contextlib.closing(database(relay.sender)) as a, contextlib.closing(database(relay.receiver)) as b:
                self.assertEqual(a.execute("SELECT count(*) FROM records WHERE state='ACKED'").fetchone()[0],n); self.assertEqual(b.execute('SELECT count(*) FROM records').fetchone()[0],n); self.assertEqual(a.execute('PRAGMA integrity_check').fetchone()[0],'ok'); self.assertEqual(b.execute('PRAGMA integrity_check').fetchone()[0],'ok')
            emit('OPERATIONS_V',dict(rows=rows,cases=[],posts=n,readbacks=n,forged_posts_held=[],slot_conflicts_held=0,automatic_post_retries=0,states={'ACKED':n},effects=n,server_errors=relay.errors,remote_requests=0)); return
        cases=[]
        for route in ('unix','tls'):
            for mode,want in [('before','HELD_UNKNOWN'),('after','ACKED'),('conflict','HELD_CONFLICT')]:
                data=wire([route,mode]); i=1000+len(cases); got=relay.transfer('JDX',route,i,data,mode=mode); self.assertEqual(got,want); before=relay.posts; again=relay.transfer('JDX',route,i,data); self.assertEqual(again,'ALREADY_ACKED' if want=='ACKED' else want); self.assertEqual(relay.posts,before); cases.append([route,mode,got,again])
        rejected=[]
        for route in ('unix','tls'):
            before=(relay.posts,relay.reads); self.assertEqual(relay.transfer('JDX',route,0,b'changed'),'HELD_CONFLICT'); self.assertEqual((relay.posts,relay.reads),before)
            data=b'forged'; digest=sha(data); ident=identity('JDX',route,9999,digest); q=dict(project='JDX',route=route,serial=9999,id=ident,digest=digest,op='POST',parts=frame_rows(data,'JDX',route))
            self.assertIsNone(relay.dispatch('JDX',route,q,wrong_key=True)); self.assertIsNone(relay.lookup(ident)); rejected.append([route,'wrong_key'])
            self.assertIsNone(relay.dispatch('JDX',route,dict(q,route='other'))); self.assertIsNone(relay.lookup(ident)); rejected.append([route,'wrong_route'])
            q['parts'][0][3]='00'*32; self.assertIsNone(relay.dispatch('JDX',route,q)); self.assertIsNone(relay.lookup(ident)); rejected.append([route,'part_digest'])
        with contextlib.closing(database(relay.sender)) as a, contextlib.closing(database(relay.receiver)) as b:
            counts=dict(a.execute('SELECT state,count(*) FROM records GROUP BY state')); self.assertEqual(counts,{'ACKED':n+2,'INTENT':4}); effects=b.execute('SELECT count(*) FROM records').fetchone()[0]; self.assertEqual(effects,n+4); self.assertEqual(a.execute('PRAGMA integrity_check').fetchone()[0],'ok'); self.assertEqual(b.execute('PRAGMA integrity_check').fetchone()[0],'ok')
        self.assertEqual(relay.posts,n+6); emit('OPERATIONS_V',dict(rows=rows,cases=cases,posts=relay.posts,readbacks=relay.reads,forged_posts_held=rejected,slot_conflicts_held=2,automatic_post_retries=0,states=counts,effects=effects,server_errors=relay.errors,remote_requests=0))

if __name__=='__main__':
    unittest.main(verbosity=2)

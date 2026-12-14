"""Phase II isolated qualification. Local fixture writes only; optional fixed read-only WAN."""
import contextlib, hashlib, hmac, http.client, http.server, json, os, pathlib, random, shutil, socket, sqlite3, ssl, statistics, subprocess, sys, tempfile, threading, time, unittest
from test_lifecycle_resolution import root, proof, verify


def wire(x): return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def sha(x): return hashlib.sha256(x).hexdigest()
def emit(k,v): print(k,json.dumps(v,sort_keys=True),flush=True)
TOKEN='synthetic-phase-ii'

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args): pass
    def reply(self,status,body=b''):
        self.send_response(status); self.send_header('Content-Length',str(len(body))); self.end_headers()
        if body: self.wfile.write(body)
    def authorized(self):
        if self.headers.get('Authorization')=='Bearer '+TOKEN: return True
        self.reply(401); return False
    def do_POST(self):
        if not self.authorized(): return
        n=int(self.headers['Content-Length']); body=self.rfile.read(n); ident=self.path.rsplit('/',1)[-1]
        with self.server.lock:
            self.server.attempts.append(ident)
            if ident!='before': self.server.effects.setdefault(ident,sha(body) if ident!='conflict' else sha(b'other'))
        if ident!='normal': self.close_connection=True; return
        self.reply(201,wire([ident,sha(body)]))
    def do_GET(self):
        if not self.authorized(): return
        if self.path.startswith('/sample/'):
            size=int(self.path.rsplit('/',1)[-1]); self.connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1); self.reply(200,b'x'*size); return
        if self.path=='/large': self.reply(200,b'x'*8192); return
        if self.path=='/rate': self.reply(429); return
        if self.path=='/redirect': self.reply(302); return
        ident=self.path.rsplit('/',1)[-1]
        with self.server.lock: value=self.server.effects.get(ident)
        self.reply(200,wire([ident,value])) if value is not None else self.reply(404)

@contextlib.contextmanager
def fixture():
    exe=shutil.which('openssl')
    if not exe: raise unittest.SkipTest('existing openssl unavailable')
    with tempfile.TemporaryDirectory() as d:
        p=pathlib.Path(d); (p/'conf').write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n')
        subprocess.run([exe,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(p/'conf'),'-keyout',str(p/'key'),'-out',str(p/'cert')],check=True,capture_output=True,timeout=20)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p/'cert',p/'key'); client=ssl.create_default_context(cafile=str(p/'cert'))
        s=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler); s.daemon_threads=True; s.effects={}; s.attempts=[]; s.lock=threading.Lock(); s.socket=ctx.wrap_socket(s.socket,server_side=True); t=threading.Thread(target=s.serve_forever,daemon=True); t.start()
        try: yield s,lambda:http.client.HTTPSConnection('127.0.0.1',s.server_port,context=client,timeout=3)
        finally: s.shutdown(); s.server_close(); t.join(5)

def request(c,method,path,body=None,token=TOKEN,cap=4096):
    try:
        c.request(method,path,body=body,headers={'Authorization':'Bearer '+token,'User-Agent':'ITR-Phase-II','Accept':'application/vnd.github+json'}); r=c.getresponse(); status=r.status
        n=r.getheader('Content-Length')
        if n is not None and (not n.isdecimal() or int(n)>cap): c.close(); return 'HELD_SIZE',status,b''
        data=r.read(cap+1)
        if len(data)>cap or (n is not None and len(data)!=int(n)): c.close(); return 'HELD_BODY',status,b''
        return 'RESPONSE',status,data
    except (OSError,http.client.HTTPException): c.close(); return 'UNCERTAIN',0,b''

def reconcile(make,ident,payload):
    with contextlib.closing(make()) as c: a=request(c,'POST','/effect/'+ident,payload)
    with contextlib.closing(make()) as c: b=request(c,'GET','/effect/'+ident)
    expected=wire([ident,sha(payload)])
    return [ident,a[0],a[1],b[1],'VERIFIED' if b==('RESPONSE',200,expected) else 'HELD_CONFLICT' if b[1]==200 else 'HELD_UNKNOWN']

def gate(rows):
    out={}
    for stage in ('train','holdout'):
        ratios=[r[3]/r[2] for r in rows if r[0]==stage]; wins=sum(x<=.9 for x in ratios)
        out[stage]={'n':len(ratios),'wins':wins,'median':statistics.median(ratios),'pass':len(ratios)==16 and wins>=14 and statistics.median(ratios)<=.9}
    return out,all(x['pass'] for x in out.values())

KEYS={str(i):('public-fixture-key-'+str(i)).encode() for i in range(3)}
def vote(w,head): return [w,head,hmac.digest(KEYS[w],wire([w,head]),'sha256').hex()]
def custody(old,new,p,votes):
    if old[0]!='fixture' or new[0]!='fixture' or new[1]<old[1]: return 'HELD_CONTEXT'
    if not verify(old[1],new[1],bytes.fromhex(old[2]),bytes.fromhex(new[2]),p): return 'HELD_PROOF'
    seen=set()
    for w,h,m in votes:
        if w not in KEYS or not hmac.compare_digest(vote(w,h)[2],m): return 'HELD_AUTH'
        if w in seen or h!=new: return 'HELD_CONFLICT'
        seen.add(w)
    return 'VERIFIED' if len(seen)>=2 else 'HELD_QUORUM'

def db(path):
    d=sqlite3.connect(path); d.execute('PRAGMA synchronous=FULL'); d.execute('CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, epoch TEXT, digest TEXT)'); d.commit(); return d

def witness(path,phase,ident,epoch,digest):
    with contextlib.closing(db(path)) as d:
        d.execute('BEGIN IMMEDIATE'); d.execute('INSERT INTO events VALUES(?,?,?)',(ident,epoch,digest))
        if phase=='before': os._exit(73)
        d.commit()
        if phase=='after': os._exit(73)

def ack(local,remote,ident,epoch,digest,authorized=True):
    if not authorized: return 'HELD_AUTH'
    row=remote.execute('SELECT epoch,digest FROM events WHERE id=?',(ident,)).fetchone()
    if row is None: return 'HELD_UNKNOWN'
    if row!=(epoch,digest): return 'HELD_CONFLICT'
    with local:
        prior=local.execute('SELECT epoch,digest FROM events WHERE id=?',(ident,)).fetchone()
        if prior is not None: return 'ALREADY_ACKED' if prior==row else 'HELD_CONFLICT'
        local.execute('INSERT INTO events VALUES(?,?,?)',(ident,epoch,digest))
    return 'ACKED'

def wan():
    if os.environ.get('ITR_PHASE_II_WAN')!='1': return {'status':'NOT_REQUESTED'}
    token=os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')
    if not token:
        try: token=subprocess.run(['gh','auth','token','--hostname','github.com'],capture_output=True,text=True,check=True,timeout=5).stdout.strip()
        except (OSError,subprocess.SubprocessError): return {'status':'HELD_AUTH'}
    if not token: return {'status':'HELD_AUTH'}
    rows=[]
    with contextlib.closing(http.client.HTTPSConnection('api.github.com',timeout=5)) as c:
        for _ in range(2):
            t=time.monotonic_ns(); kind,status,data=request(c,'GET','/repos/Hritik-Vashishth/JDX/issues/1',token=token,cap=65536)
            try: obj=json.loads(data); valid=kind=='RESPONSE' and status==200 and obj['number']==1 and obj['repository_url']=='https://api.github.com/repos/Hritik-Vashishth/JDX'
            except (ValueError,KeyError,TypeError): valid=False
            rows.append([kind,status,time.monotonic_ns()-t,valid])
            if not valid: break
    return {'status':'VERIFIED_READS' if len(rows)==2 and all(r[3] for r in rows) else 'HELD','rows':rows}

class Tests(unittest.TestCase):
    def test_native(self):
        with fixture() as (s,make):
            rows=[reconcile(make,i,b'phase-ii') for i in ('normal','before','after','conflict')]
            self.assertEqual([r[-1] for r in rows],['VERIFIED','HELD_UNKNOWN','VERIFIED','HELD_CONFLICT']); self.assertEqual(s.attempts,['normal','before','after','conflict']); self.assertEqual(len(s.effects),3)
            controls=[]
            for path,token,expected in [('/sample/64','wrong',('RESPONSE',401)),('/large',TOKEN,('HELD_SIZE',200)),('/rate',TOKEN,('RESPONSE',429)),('/redirect',TOKEN,('RESPONSE',302))]:
                with contextlib.closing(make()) as c: got=request(c,'GET',path,token=token); self.assertEqual(got[:2],expected); controls.append([path,*got[:2]])
            emit('NATIVE_II',{'writes':rows,'attempts':s.attempts,'effects':len(s.effects),'controls':controls})
        emit('WAN_II',wan())
    def test_adaptive(self):
        rows=[]; rng=random.Random(7691842826)
        with fixture() as (_,make):
            for stage,size in [('train',384),('holdout',1536)]:
                for i in range(16):
                    order=[0,1]; rng.shuffle(order); times={}
                    for reuse in order:
                        start=time.monotonic_ns()
                        with contextlib.closing(make()) as c:
                            for j in range(2):
                                self.assertEqual(request(c,'GET','/sample/'+str(size)),('RESPONSE',200,b'x'*size))
                                if j==0 and not reuse: c.close()
                                if j==0: sock=c.sock
                                if j==1 and reuse: self.assertIs(c.sock,sock)
                        times[reuse]=time.monotonic_ns()-start
                    rows.append([stage,i,times[0],times[1],order,size])
        decisions,admit=gate(rows); self.assertEqual(len(rows),32); self.assertFalse(gate([[s,i,100,100] for s in ('train','holdout') for i in range(16)])[1]); self.assertTrue(gate([[s,i,100,50] for s in ('train','holdout') for i in range(16)])[1]); emit('ADAPTIVE_II',{'rows':rows,'decisions':decisions,'admit_fixture_only':admit})
    def test_custody(self):
        xs=[wire(['phase-ii',i]) for i in range(65)]; old=['fixture',17,root(xs[:17]).hex()]; new=['fixture',65,root(xs).hex()]; p=proof(17,xs); a,b,c=[vote(w,new) for w in KEYS]; fork=['fixture',65,sha(b'fork')]
        cases=[(old,new,p,[a,b],'VERIFIED'),(old,new,p,[a,b,c],'VERIFIED'),(old,new,p,[a],'HELD_QUORUM'),(old,new,p,[a,a],'HELD_CONFLICT'),(old,new,p,[a,b,vote('2',fork)],'HELD_CONFLICT'),(old,new,p,[a,['1',new,'0'*64]],'HELD_AUTH'),(old,new,p[:-1],[a,b],'HELD_PROOF'),(old,['other',65,new[2]],p,[a,b],'HELD_CONTEXT'),(new,old,[],[a,b],'HELD_CONTEXT')]
        for o,n,q,v,want in cases: self.assertEqual(custody(o,n,q,v),want)
        emit('CUSTODY_II',{'cases':[x[-1] for x in cases],'proof_nodes':len(p),'same_host_fixture_keys':True})
    def test_epistemic(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); remote=p/'witness'; local=p/'local'; rows=[]
            for phase in ('before','after'):
                x=subprocess.run([sys.executable,'-B',__file__,'--crash',str(remote),phase,phase,'e2',sha(b'event')],timeout=10); self.assertEqual(x.returncode,73)
                with contextlib.closing(db(local)) as l,contextlib.closing(db(remote)) as w:
                    got=ack(l,w,phase,'e2',sha(b'event')); self.assertEqual(got,'HELD_UNKNOWN' if phase=='before' else 'ACKED'); rows.append([phase,x.returncode,got])
            with contextlib.closing(db(local)) as l,contextlib.closing(db(remote)) as w:
                cases=[('e2',sha(b'event'),True,'ALREADY_ACKED'),('e1',sha(b'event'),True,'HELD_CONFLICT'),('e2',sha(b'other'),True,'HELD_CONFLICT'),('e2',sha(b'event'),False,'HELD_AUTH')]
                for e,h,allowed,want in cases: self.assertEqual(ack(l,w,'after',e,h,allowed),want)
                self.assertEqual(l.execute('SELECT count(*) FROM events').fetchone()[0],1); self.assertEqual(w.execute('SELECT count(*) FROM events').fetchone()[0],1)
            # The two local stores are not independent trust domains. Restoring both loses history.
            for f in (remote,local): f.unlink()
            with contextlib.closing(db(local)) as l,contextlib.closing(db(remote)) as w: self.assertEqual(ack(l,w,'after','e2',sha(b'event')),'HELD_UNKNOWN')
            emit('EPISTEMIC_II',{'crashes':rows,'controls':[x[-1] for x in cases],'joint_loss':'HELD_UNKNOWN','external_anchor':False})

if __name__=='__main__':
    if len(sys.argv)==7 and sys.argv[1]=='--crash': witness(*sys.argv[2:]); sys.exit(99)
    unittest.main(verbosity=2)
